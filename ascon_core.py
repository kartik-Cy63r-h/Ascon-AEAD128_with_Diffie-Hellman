
MASK=(1<<64)-1



RC = [0x3c,0x2d,0x1e,0x0f,0xf0,0xe1,0xd2,0xc3,
      0xb4,0xa5,0x96,0x87,0x78,0x69,0x5a,0x4b]

IV_AEAD128=0x00001000808c0001


def rotr64(x,n):
    return ((x>>n)|(x<<(64-n)))&MASK


def sbox_layer(s):
    """Bit-sliced S-box: word s[i] holds bit x_i of all 64 columns."""
    x0,x1,x2,x3,x4=s
    x0^=x4
    x4^=x3
    x2^=x1
    t0=~x0 & x1
    t1=~x1 & x2
    t2=~x2 & x3
    t3=~x3 & x4
    t4=~x4 & x0
    x0^=t1
    x1^=t2
    x2^=t3
    x3^=t4
    x4^=t0
    x1^=x0
    x0^=x4
    x3^=x2
    x2=~x2&MASK
    s[0],s[1],s[2],s[3],s[4]=x0,x1,x2,x3,x4


def linear_layer(s):
    s[0]^=rotr64(s[0],19)^rotr64(s[0], 28)
    s[1]^=rotr64(s[1],61)^rotr64(s[1], 39)
    s[2]^=rotr64(s[2],1)^rotr64(s[2], 6)
    s[3]^=rotr64(s[3],10)^rotr64(s[3], 17)
    s[4]^=rotr64(s[4],7)^rotr64(s[4], 41)


def permute(s, rounds):
    for i in range(rounds):
        s[2] ^= RC[16 - rounds + i]
        sbox_layer(s)
        linear_layer(s)




def load_partial(data, n):
    """First n (0..15) bytes of data as two words, without the padding bit."""
    if n < 8:
        return int.from_bytes(data[:n], "little"), 0
    return int.from_bytes(data[:8], "little"), int.from_bytes(data[8:n], "little")


def pad_bit(n):
    """The single '1' padding bit for a partial block of n bytes, as two words."""
    if n<8:
        return 1<<(8*n),0
    return 0,1<<(8*(n-8))


def pad_words(data,n):
    w0,w1=load_partial(data,n)
    m0,m1=pad_bit(n)
    return w0^m0,w1^m1


def low_bytes_mask(k):
    return MASK if k>=8 else (1<<(8*k))-1



def ct_equal(a,b):
    """Compare two equal-length byte strings, looking at every byte before deciding."""
    if len(a) != len(b):
        return False
    acc=0
    for x,y in zip(a,b):
        acc|=x^y
    return acc==0


def _init(key, nonce):
    k0=int.from_bytes(key[:8], "little")
    k1=int.from_bytes(key[8:16], "little")
    s = [IV_AEAD128, k0, k1,
         int.from_bytes(nonce[:8], "little"), int.from_bytes(nonce[8:16], "little")]
    permute(s,12)
    s[3]^=k0
    s[4]^=k1
    return s,k0,k1


def _absorb_ad(s,ad):
    if len(ad)>0:
        i=0
        while len(ad)-i>=16:
            s[0]^=int.from_bytes(ad[i:i + 8], "little")
            s[1]^=int.from_bytes(ad[i + 8:i + 16], "little")
            permute(s,8)
            i=i+16
        w0,w1=pad_words(ad[i:], len(ad) - i)
        s[0]^=w0
        s[1]^=w1
        permute(s,8)
    s[4]^=1<<63  


def _finish(s,k0,k1):
    s[2]^=k0
    s[3]^=k1


    
    permute(s, 12)
    s[3]^=k0
    s[4]^=k1
    return s[3].to_bytes(8,"little")+s[4].to_bytes(8,"little")


def encrypt(key,nonce,ad,pt):
    """Return (ciphertext, tag). key and nonce are 16 bytes each."""
    s,k0,k1=_init(key, nonce)
    _absorb_ad(s, ad)
    out=bytearray()
    i=0
    while len(pt)-i>=16:
        s[0]=s[0]^int.from_bytes(pt[i:i+8],"little")
        s[1]=s[i]^int.from_bytes(pt[i+8:i+16],"little")
        out=out+s[0].to_bytes(8,"little")+s[1].to_bytes(8,"little")
        permute(s,8)
        i=i+16
    n=len(pt)-i
    d0,d1=load_partial(pt[i:],n)
    s[0]^=d0
    s[1]^=d1
    out+=(s[0].to_bytes(8, "little") + s[1].to_bytes(8, "little"))[:n]
    m0,m1=pad_bit(n)
    s[0]^=m0
    s[1]^=m1
    return bytes(out), _finish(s,k0,k1)


def decrypt(key,nonce,ad,ct,tag):
    """Return the plaintext, or None if the tag does not verify (nothing else is released)."""
    s,k0,k1=_init(key,nonce)
    _absorb_ad(s,ad)
    out=bytearray()
    i=0
    while len(ct)-i>=16:
        c0=int.from_bytes(ct[i:i+8],"little")
        c1=int.from_bytes(ct[i+8:i+16],"little")
        out=out+(s[0] ^ c0).to_bytes(8,"little")+(s[1]^c1).to_bytes(8,"little")
        s[0],s[1]=c0,c1
        permute(s,8)
        i=i+16
    n=len(ct)-i
    c0,c1=load_partial(ct[i:],n)
    out+=((s[0]^c0).to_bytes(8,"little")+(s[1]^c1).to_bytes(8,"little"))[:n]
    keep0=MASK^low_bytes_mask(min(n,8))
    keep1=MASK^low_bytes_mask(max(n-8,0))
    s[0]=(s[0]&keep0)|c0
    s[1]=(s[1]&keep1)|c1
    m0,m1=pad_bit(n)
    s[0]^=m0
    s[1]^=m1
    calc=_finish(s,k0,k1)
    if not ct_equal(calc,bytes(tag)):
        for j in range(len(out)):
            out[j] = 0
        return None
    return bytes(out)
