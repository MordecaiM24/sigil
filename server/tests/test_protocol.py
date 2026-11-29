import base64
from datetime import datetime, timedelta, timezone
import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from sigil_server.app import APP_ID, create_app, digest, enroll_msg, post_msg
from sigil_server.appattest import sha256


def enc(b): return base64.urlsafe_b64encode(b).decode().rstrip('=')
def point(k): return k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
def sign(k, m): return k.sign(m, ec.ECDSA(hashes.SHA256()))

def cert(name, issuer, key, issuer_key, ca=False, nonce=None, *, key_cert_sign=None,
         path_length=None, basic_constraints=True, unknown_critical=False, key_usage_present=True):
    now = datetime.now(timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)))
    if basic_constraints:
        b = b.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    if key_usage_present and (key_cert_sign is not None or ca):
        sign_certs = ca if key_cert_sign is None else key_cert_sign
        b = b.add_extension(x509.KeyUsage(digital_signature=not sign_certs, content_commitment=False,
                            key_encipherment=False, data_encipherment=False, key_agreement=False,
                            key_cert_sign=sign_certs, crl_sign=False, encipher_only=False,
                            decipher_only=False), critical=True)
    if unknown_critical:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier('1.2.3.4.5'), b'\x05\x00'), critical=True)
    if nonce is not None:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier('1.2.840.113635.100.8.2'), b'\x30\x24\xa1\x22\x04\x20'+nonce), critical=False)
    return b.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

@pytest.fixture
def rig(tmp_path):
    rk, ik, ak, bk = [ec.generate_private_key(ec.SECP256R1()) for _ in range(4)]
    root = cert('root','root',rk,rk,True)
    inter = cert('inter','root',ik,rk,True)
    pem = x509.load_der_x509_certificate(root).public_bytes(serialization.Encoding.PEM)
    client = TestClient(create_app(root_ca_pem=pem, event_path=tmp_path/'events.jsonl'))
    kid, bp = sha256(point(ak)), point(bk)
    def challenge(mode, op): return client.post('/challenge', json={'mode':mode,'purpose':op}).json()['challenge']
    def attest(mode, ch, *, app_id=APP_ID, aaguid=b'appattestdevelop', count=0, kid_override=None, nonce_override=None, credential_override=None, key_text=None):
        k = kid_override or kid
        key_text = key_text or enc(k)
        extra = key_text + ('.'+digest(bp) if mode=='C' else '')
        msg = enroll_msg(mode,ch,extra)
        credential = credential_override or k
        auth = sha256(app_id.encode())+b'\x40'+count.to_bytes(4,'big')+aaguid+len(credential).to_bytes(2,'big')+credential
        leaf = cert('leaf','inter',ak,ik,nonce=nonce_override or sha256(auth+sha256(msg)))
        data = cbor2.dumps({'fmt':'apple-appattest','attStmt':{'x5c':[leaf,inter],'receipt':b'receipt'},'authData':auth})
        p={'challenge':ch,'keyId':key_text,'attestation':enc(data)}
        if mode=='C': p.update(bioPublicKey=enc(bp), bioSignature=enc(sign(bk,msg)))
        return p
    def assertion(ch, body, *, mode='B', counter=1, app_id=APP_ID, bio_sig=b'', cover=True):
        m=post_msg(mode,ch,body)
        h=sha256(m+bio_sig) if mode=='C' and cover else sha256(m)
        auth=sha256(app_id.encode())+b'\0'+counter.to_bytes(4,'big')
        return enc(cbor2.dumps({'signature':sign(ak,sha256(auth+h)),'authenticatorData':auth}))
    return locals()

def test_a(rig):
    c=rig['client']; ch=rig['challenge']('A','enroll'); k=ec.generate_private_key(ec.SECP256R1()); pub=point(k)
    p={'challenge':ch,'publicKey':enc(pub),'signature':enc(sign(k,enroll_msg('A',ch,digest(pub))))}
    r=c.post('/a/enroll',json=p); assert r.status_code==200
    assert c.post('/a/enroll',json=p).json()['reason']=='challenge_unknown'
    ch=rig['challenge']('A','post'); p={'deviceId':r.json()['deviceId'],'challenge':ch,'body':'hi','signature':enc(sign(k,post_msg('A',ch,'hi')))}
    assert c.post('/a/post',json=p).status_code==200
    p.update(challenge=rig['challenge']('A','post'),body='other')
    assert c.post('/a/post',json=p).json()['reason']=='bio_sig'
    assert sum(row['pass'] for row in c.get('/summary').json())==2
    assert len(c.get('/events').json())==4
    c.post('/reset'); assert c.get('/events').json()==[]

@pytest.mark.parametrize('change,reason', [({'app_id':'wrong'},'app_id'),({'aaguid':b'wrong-aaguid!!!!'},'aaguid'),({'count':1},'attest_counter'),({'kid_override':b'x'*32},'key_id_mismatch'),({'nonce_override':b'x'*32},'attest_nonce')])
def test_bad_attestation(rig,change,reason):
    ch=rig['challenge']('B','enroll')
    assert rig['client'].post('/b/enroll',json=rig['attest']('B',ch,**change)).json()['reason']==reason

def test_b(rig):
    c=rig['client']; challenge=rig['challenge']; attest=rig['attest']; assertion=rig['assertion']
    ch=challenge('C','enroll'); assert c.post('/b/enroll',json=attest('B',ch)).json()['reason']=='challenge_scope'
    ch=challenge('B','post'); assert c.post('/b/enroll',json=attest('B',ch)).json()['reason']=='challenge_scope'
    ch=challenge('B','enroll'); c.app.state.store.challenges[ch]=('B','enroll',0)
    assert c.post('/b/enroll',json=attest('B',ch)).json()['reason']=='challenge_expired'
    ch=challenge('B','enroll'); p=attest('B',ch); assert c.post('/b/enroll',json=p).status_code==200
    assert c.post('/b/enroll',json=p).json()['reason']=='challenge_unknown'; dev=p['keyId']
    ch=challenge('B','post'); p={'deviceId':dev,'challenge':ch,'body':'hi','assertion':assertion(ch,'hi')}
    assert c.post('/b/post',json=p).status_code==200
    ch=challenge('B','post'); p.update(challenge=ch,assertion=assertion(ch,'hi',counter=1))
    assert c.post('/b/post',json=p).json()['reason']=='counter_replay'
    ch=challenge('B','post'); p.update(challenge=ch,assertion=assertion(ch,'other',counter=2))
    assert c.post('/b/post',json=p).json()['reason']=='assert_sig'
    ch=challenge('B','post'); p.update(challenge=ch,assertion=assertion(ch,'hi',counter=2,app_id='wrong'))
    assert c.post('/b/post',json=p).json()['reason']=='app_id'

def test_c(rig):
    c=rig['client']; challenge=rig['challenge']; attest=rig['attest']; assertion=rig['assertion']; bk=rig['bk']
    ch=challenge('C','enroll'); p=attest('C',ch); assert c.post('/c/enroll',json=p).status_code==200; dev=p['keyId']
    ch=challenge('C','post'); bs=sign(bk,post_msg('C',ch,'hi'))
    p={'deviceId':dev,'challenge':ch,'body':'hi','bioSignature':enc(bs),'assertion':assertion(ch,'hi',mode='C',bio_sig=bs)}
    assert c.post('/c/post',json=p).status_code==200
    ch=challenge('C','post'); p.update(challenge=ch,bioSignature=enc(sign(bk,b'wrong')))
    assert c.post('/c/post',json=p).json()['reason']=='bio_sig'
    ch=challenge('C','post'); bs=sign(bk,post_msg('C',ch,'hi'))
    p.update(challenge=ch,bioSignature=enc(bs),assertion=assertion(ch,'hi',mode='C',counter=2,bio_sig=bs,cover=False))
    assert c.post('/c/post',json=p).json()['reason']=='assert_sig'
    ch=challenge('C','enroll'); p=attest('C',ch); p['bioPublicKey']=enc(point(ec.generate_private_key(ec.SECP256R1())))
    assert c.post('/c/enroll',json=p).json()['reason']=='bio_sig'
    ch=challenge('C','enroll'); p=attest('C',ch)
    swapped=ec.generate_private_key(ec.SECP256R1()); swapped_pub=point(swapped)
    p['bioPublicKey']=enc(swapped_pub)
    p['bioSignature']=enc(sign(swapped,enroll_msg('C',ch,p['keyId']+'.'+digest(swapped_pub))))
    assert c.post('/c/enroll',json=p).json()['reason']=='attest_nonce'

def test_attestation_chain_credential_and_encodings(rig):
    c=rig['client']; challenge=rig['challenge']; attest=rig['attest']
    ch=challenge('B','enroll'); p=attest('B',ch,credential_override=b'x'*32)
    assert c.post('/b/enroll',json=p).json()['reason']=='credential_id'
    ch=challenge('B','enroll'); p=attest('B',ch)
    obj=cbor2.loads(base64.urlsafe_b64decode(p['attestation']+'='*(-len(p['attestation'])%4)))
    obj['attStmt']['x5c'][1]=rig['root']
    p['attestation']=enc(cbor2.dumps(obj))
    assert c.post('/b/enroll',json=p).json()['reason']=='attest_chain'
    ch=challenge('B','enroll'); p=attest('B',ch)
    obj=cbor2.loads(base64.urlsafe_b64decode(p['attestation']+'='*(-len(p['attestation'])%4)))
    attacker=ec.generate_private_key(ec.SECP256R1())
    obj['attStmt']['x5c'][1]=cert('inter','root',rig['ik'],attacker,True)
    p['attestation']=enc(cbor2.dumps(obj))
    assert c.post('/b/enroll',json=p).json()['reason']=='attest_chain'
    ch=challenge('B','enroll'); p=attest('B',ch)
    # Standard base64 and padding are accepted for binary fields. The keyId
    # string itself is signed, so generate an attestation for that exact text.
    standard=base64.b64encode(rig['kid']).decode()
    p=attest('B',ch,key_text=standard)
    assert c.post('/b/enroll',json=p).status_code==200
    ch=challenge('B','enroll')
    # Padded base64url for the CBOR blob does not alter the signed message.
    p=attest('B',ch); p['attestation']+='='*(-len(p['attestation'])%4)
    assert c.post('/b/enroll',json=p).status_code==200

def test_production_aaguid(rig, tmp_path):
    c=TestClient(create_app(root_ca_pem=rig['pem'], production=True, event_path=tmp_path/'production.jsonl'))
    ch=c.post('/challenge',json={'mode':'B','purpose':'enroll'}).json()['challenge']
    p=rig['attest']('B',ch,aaguid=b'appattest'+bytes(7))
    assert c.post('/b/enroll',json=p).status_code==200


@pytest.mark.parametrize('target,change', [
    ('intermediate', {'ca': False}),
    ('intermediate', {'ca': False, 'key_cert_sign': True}),
    ('intermediate', {'ca': True, 'key_usage_present': False}),
    ('intermediate', {'ca': True, 'key_cert_sign': False}),
    ('intermediate', {'ca': True, 'unknown_critical': True}),
    ('leaf', {'ca': True}),
    ('leaf', {'unknown_critical': True}),
])
def test_chain_profile_rejects(rig, target, change):
    from sigil_server.appattest import VerifyError, _chain
    root = x509.load_der_x509_certificate(rig['root'])
    if target == 'intermediate':
        inter = x509.load_der_x509_certificate(cert('inter', 'root', rig['ik'], rig['rk'], **change))
        leaf = x509.load_der_x509_certificate(cert('leaf', 'inter', rig['ak'], rig['ik']))
    else:
        inter = x509.load_der_x509_certificate(rig['inter'])
        leaf = x509.load_der_x509_certificate(cert('leaf', 'inter', rig['ak'], rig['ik'], **change))
    with pytest.raises(VerifyError, match='^attest_chain$'):
        _chain(leaf, inter, root)


def test_chain_allows_zero_path_length_and_leaf_without_basic_constraints(rig):
    from sigil_server.appattest import _chain
    root = x509.load_der_x509_certificate(rig['root'])
    inter = x509.load_der_x509_certificate(cert('inter', 'root', rig['ik'], rig['rk'], ca=True, path_length=0))
    leaf = x509.load_der_x509_certificate(cert('leaf', 'inter', rig['ak'], rig['ik'], basic_constraints=False))
    _chain(leaf, inter, root)


def test_chain_path_length_zero_rejects_subordinate_ca(rig):
    from sigil_server.appattest import VerifyError, _chain
    root = x509.load_der_x509_certificate(rig['root'])
    inter = x509.load_der_x509_certificate(cert('inter', 'root', rig['ik'], rig['rk'], ca=True, path_length=0))
    subordinate_ca = x509.load_der_x509_certificate(cert('leaf', 'inter', rig['ak'], rig['ik'], ca=True))
    with pytest.raises(VerifyError, match='^attest_chain$'):
        _chain(subordinate_ca, inter, root)


def test_chain_rejects_expired_certificate_at_validation_time(rig):
    from sigil_server.appattest import VerifyError, _chain
    leaf = x509.load_der_x509_certificate(cert('leaf', 'inter', rig['ak'], rig['ik']))
    inter = x509.load_der_x509_certificate(rig['inter'])
    root = x509.load_der_x509_certificate(rig['root'])
    with pytest.raises(VerifyError, match='^attest_chain$'):
        _chain(leaf, inter, root, at=datetime.now(timezone.utc) + timedelta(days=2))


def test_chain_rejects_wrong_issuer_name(rig):
    from sigil_server.appattest import VerifyError, _chain
    leaf = x509.load_der_x509_certificate(cert('leaf', 'other', rig['ak'], rig['ik']))
    inter = x509.load_der_x509_certificate(rig['inter'])
    root = x509.load_der_x509_certificate(rig['root'])
    with pytest.raises(VerifyError, match='^attest_chain$'):
        _chain(leaf, inter, root)


def test_devices_and_enrollment_labels(rig):
    client = rig['client']
    assert client.get('/devices').json() == []
    ch = rig['challenge']('B', 'enroll')
    payload = rig['attest']('B', ch) | {'clientLabel': 'phone-1'}
    assert client.post('/b/enroll', json=payload).status_code == 200
    row = client.get('/devices').json()[0]
    assert row['deviceId'] == payload['keyId']
    assert row['mode'] == 'B' and row['counter'] == 0
    assert isinstance(row['enrolledAt'], float) and row['clientLabel'] == 'phone-1'
    assert client.get('/events').json()[-1]['clientLabel'] == 'phone-1'
    ch = rig['challenge']('B', 'post')
    post = {'deviceId': payload['keyId'], 'challenge': ch, 'body': 'hi',
            'assertion': rig['assertion'](ch, 'hi'), 'clientLabel': 'post-label'}
    assert client.post('/b/post', json=post).status_code == 200
    assert client.get('/devices').json()[0]['counter'] == 1
    assert client.get('/devices').json()[0]['clientLabel'] == 'phone-1'
    client.post('/reset')
    assert client.get('/devices').json() == []


def test_failed_enrollment_logs_untrusted_label(rig):
    payload = rig['attest']('B', 'unknown') | {'clientLabel': 'test-failure'}
    assert rig['client'].post('/b/enroll', json=payload).json()['reason'] == 'challenge_unknown'
    event = rig['client'].get('/events').json()[-1]
    assert event['op'] == 'enroll' and event['clientLabel'] == 'test-failure'
