
"""Self-checks: permutation constant, S-box table, padding, AEAD properties, DH prime, SHA-256."""
import hashlib
import sys

import ascon_core as ac




failures = 0




def check(cond, what):
    global failures
    print(("[PASS] " if cond else "[FAIL] ")+what)
    if not cond:
        failures += 1


def miller_rabin(n):
    bases = [2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53]
    d=n-1
    s=0
    while (d%2==0 or d%2==0):
        d //=2
        s=s+1
    for a in bases:
        x=pow(a,d,n)
        if x in (1,n-1):
            continue
        for _ in range(s-1):
            x=x*x%n
            if x==n-1:
                break
        else:
            return False
    return True


def main():

    s = [0x0000080000cc0003,0,0,0,0]
    ac.permute(s,12)
    check(s == [0xda82ce768d9447eb,0xcc7ce6c75f1ef969,0xe7508fd780085631,
                0x0ee0ea53416b58cc,0xe0547524db6f0bde],
          "p[12] matches the published Ascon-XOF128 constant")

    table = [0x04,0x0b,0x1f,0x14,0x1a,0x15,0x09,0x02,0x1b,0x05,0x08,0x12,0x1d,0x03,0x06,0x1c,
             0x1e,0x13,0x07,0x0e,0x00,0x0d,0x11,0x18,0x10,0x0c,0x01,0x19,0x16,0x0a,0x0f,0x17]
    ok=True
    for v in range(32):
        st=[(v>>(4-i))&1 for i in range(5)]
        ac.sbox_layer(st)
        y=0
        for i in range(5):
            y=(y<<1)|(st[i]&1)
        ok=ok and y==table[v]
    check(ok,"bit-sliced S-box reproduces all 32 entries of Table 6")


    ok=True
    data=bytes(0x11*(i+1)&0xff for i in range(16))
    for n in range(16):
        ref=bytearray(16)
        ref[:n]=data[:n]
        ref[n]=1
        ok=ok and ac.pad_words(data, n)==(int.from_bytes(ref[:8], "little"),
                                              int.from_bytes(ref[8:], "little"))
    check(ok and ac.pad_words(b"",0)==(1,0), "padding rule for n = 0..15 bytes")


    key=bytes(range(16))
    nonce=bytes(range(16, 32))
    ct,tag=ac.encrypt(key,nonce,b"",b"")
    check(ct==b"" and tag.hex()=="4f9c278211bec9316bf68f46ee8b2ec6", "KAT: empty AD and PT tag")


    key=bytes((i * 7 + 1) & 0xff for i in range(16))
    nonce=bytes(255 - i for i in range(16))
    rt=True
    tamper=True
    for al in range(41):
        for pl in range(41):
            ad=bytes((i + 3) & 0xff for i in range(al))
            pt=bytes((i * 5 + 9) & 0xff for i in range(pl))
            ct,tag=ac.encrypt(key,nonce,ad,pt)
            rt=rt and ac.decrypt(key,nonce,ad,ct,tag)==pt
            bad = tag[:15]+bytes([tag[15] ^ 0x80])
            tamper=tamper and ac.decrypt(key,nonce,ad,ct,bad) is None
            if pl:
                ct2=ct[:-1]+bytes([ct[-1]^1])
                tamper=tamper and ac.decrypt(key,nonce,ad,ct2,tag) is None
            if al:
                ad2=bytes([ad[0] ^ 1]) + ad[1:]
                tamper=tamper and ac.decrypt(key,nonce,ad2,ct,tag) is None
    check(rt,"encrypt/decrypt round trip for AD and PT lengths 0..40")
    check(tamper,"tampered tag, ciphertext and AD are rejected with no plaintext")


    check(hashlib.sha256(b"abc").hexdigest() ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 of abc")


    src=open("dhdemo").read()
    ns={}
    start=src.index("P = int(")
    end=src.index("G = 2")
    exec(src[start:end], ns)
    p=ns["P"]
    check(p.bit_length()==2048,"MODP-14 prime is 2048 bits")
    check(miller_rabin(p),"p passes Miller-Rabin")
    check(miller_rabin((p-1)//2),"(p-1)/2 passes Miller-Rabin")

    print("SOME CHECKS FAILED" if failures else "ALL CHECKS PASSED")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
