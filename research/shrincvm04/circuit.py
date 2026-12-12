"""Fixed-schedule Boolean SHA-256 component. Public verification research only."""
import struct
from hashlib import sha256

MASK = (1 << 32) - 1
IV = tuple(int(x,16) for x in "6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19".split())
K = tuple(int(x,16) for x in """
428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2
""".split())
# Each operation is a bank of 32 Boolean gates, including zero-padded lanes.
# Rotations and shifts are wiring; no constant folding is credited.
XOR_PER_BLOCK, AND_PER_BLOCK = 156928, 217344

def rotr(x,n):
    return (x >> n) | ((x << (32-n)) & MASK)

class GateSHA:
    def __init__(self):
        self.xors = self.ands = self.blocks = 0
    def xor(self,a,b):
        self.xors += 32
        return a ^ b
    def and_(self,a,b):
        self.ands += 32
        return a & b
    def add(self,*words):
        a=words[0]
        for b in words[1:]:
            p0=self.xor(a,b)
            p=p0
            g=self.and_(a,b)
            # Prefix generate and propagate are disjoint, so XOR implements OR.
            for d in (1,2,4,8,16):
                g=self.xor(g,self.and_(p,(g<<d)&MASK))
                p=self.and_(p,(p<<d)&MASK)
            a=self.xor(p0,(g<<1)&MASK)
        return a
    def sigma(self,x,a,b,c,small=False):
        return self.xor(self.xor(rotr(x,a),rotr(x,b)),x>>c if small else rotr(x,c))
    def compress(self,state,block):
        assert len(state)==8 and len(block)==64
        before=(self.xors,self.ands)
        w=list(struct.unpack(">16I",block))
        for i in range(16,64):
            w.append(self.add(w[i-16],self.sigma(w[i-15],7,18,3,True),w[i-7],self.sigma(w[i-2],17,19,10,True)))
        a,b,c,d,e,f,g,h=state
        for i in range(64):
            ch=self.xor(g,self.and_(e,self.xor(f,g)))
            maj=self.xor(self.and_(a,b),self.and_(c,self.xor(a,b)))
            t1=self.add(h,self.sigma(e,6,11,25),ch,K[i],w[i])
            t2=self.add(self.sigma(a,2,13,22),maj)
            a,b,c,d,e,f,g,h=self.add(t1,t2),a,b,c,self.add(d,t1),e,f,g
        out=tuple(self.add(x,y) for x,y in zip(state,(a,b,c,d,e,f,g,h)))
        assert (self.xors-before[0],self.ands-before[1])==(XOR_PER_BLOCK,AND_PER_BLOCK)
        self.blocks+=1
        return out
    def digest(self,data):
        assert isinstance(data,bytes)
        padded=data+b"\x80"+bytes((55-len(data))%64)+struct.pack(">Q",len(data)*8)
        state=IV
        for i in range(0,len(padded),64):
            state=self.compress(state,padded[i:i+64])
        return struct.pack(">8I",*state)

def selftest():
    # Deterministic 32-bit modular addition controls; no secret inputs.
    import random
    r=random.Random(4)
    c=GateSHA()
    for a,b in [(0,0),(MASK,1),(MASK,MASK),(0xaaaaaaaa,0x55555555)]+[(r.getrandbits(32),r.getrandbits(32)) for _ in range(1000)]:
        assert c.add(a,b)==(a+b)&MASK
    cases=[]
    for n in (0,1,3,55,56,63,64,65,119,120,128,172,264,347,356,598,646,768):
        msg=bytes((i*37+11)%256 for i in range(n))
        c=GateSHA()
        got=c.digest(msg)
        assert got==sha256(msg).digest()
        assert c.blocks==(n+9+63)//64
        cases.append({"length":n,"blocks":c.blocks,"sha256":got.hex()})
    assert GateSHA().digest(b"abc").hex()=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    return {"adder_cases":1004,"sha_cases":cases,"xor_per_block":XOR_PER_BLOCK,"and_per_block":AND_PER_BLOCK}
