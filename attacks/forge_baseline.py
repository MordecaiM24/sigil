# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography>=44", "cbor2>=5.6"]
# ///
"""No-device forgery control for all three modes."""
import argparse
import base64
import hashlib
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def enc(b): return base64.urlsafe_b64encode(b).decode().rstrip('=')
def sha(b): return hashlib.sha256(b).digest()

def call(server, path, data):
    req = Request(server.rstrip('/')+path, json.dumps(data).encode(), {'Content-Type':'application/json'})
    try:
        with urlopen(req, timeout=10) as r: return r.status, json.load(r)
    except HTTPError as e: return e.code, json.load(e)

def challenge(server, mode, purpose):
    status, data = call(server, '/challenge', {'mode':mode,'purpose':purpose})
    if status != 200: raise RuntimeError(data)
    return data['challenge']

def main():
    p=argparse.ArgumentParser(); p.add_argument('--server',default='http://127.0.0.1:8787'); p.add_argument('-n',type=int,default=3)
    a=p.parse_args()
    if a.n<1: p.error('-n must be positive')
    key=ec.generate_private_key(ec.SECP256R1())
    pub=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
    sign=lambda m: enc(key.sign(m,ec.ECDSA(hashes.SHA256())))
    label='forge-script'; ch=challenge(a.server,'A','enroll')
    m=f'sigil-v0|A|enroll|{ch}|{sha(pub).hex()}'.encode()
    status,data=call(a.server,'/a/enroll',{'challenge':ch,'publicKey':enc(pub),'signature':sign(m),'clientLabel':label})
    a_ok=status==200; accepted=0
    if a_ok:
        for i in range(a.n):
            ch=challenge(a.server,'A','post'); body=f'forged post {i+1}'
            m=f'sigil-v0|A|post|{ch}|{sha(body.encode()).hex()}'.encode()
            status,_=call(a.server,'/a/post',{'deviceId':data['deviceId'],'challenge':ch,'body':body,'signature':sign(m),'clientLabel':label})
            accepted+=status==200
    fake=enc(cbor2.dumps({'fmt':'apple-appattest','attStmt':{'x5c':[],'receipt':b''},'authData':b''}))
    outcomes=[]
    for mode in ('B','C'):
        ch=challenge(a.server,mode,'enroll'); kid=enc(sha(pub))
        payload={'challenge':ch,'keyId':kid,'attestation':fake,'clientLabel':label}
        if mode=='C':
            m=f'sigil-v0|C|enroll|{ch}|{kid}.{sha(pub).hex()}'.encode()
            payload.update(bioPublicKey=enc(pub),bioSignature=sign(m))
        status,result=call(a.server,f'/{mode.lower()}/enroll',payload)
        outcomes.append((mode,status!=200,result.get('reason','unexpected_pass')))
    print('mode  operation     attack     detail')
    print(f'A     enroll        {"accepted" if a_ok else "blocked "}   software key')
    print(f'A     post x{a.n:<6} {"accepted" if accepted==a.n else "blocked "}   {accepted}/{a.n} accepted')
    for mode,rejected,reason in outcomes:
        print(f'{mode}     fake enroll   {"blocked " if rejected else "accepted"}   {reason}')
    if not (a_ok and accepted==a.n and all(r for _,r,_ in outcomes)): raise SystemExit(1)

if __name__=='__main__': main()
