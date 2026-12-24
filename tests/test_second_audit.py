"""Attacks from the second Grokbot audit (December 2026), kept as tests. Written by CAIN; passing them does not show the package is secure."""
import hashlib, json
import pytest
from actionreceipt.engine import ReceiptStore

def h(o): return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
def store(n=3):
    s=ReceiptStore(); return s,[s.record(agent='a',action=f'x{i}',decision='deny',reason='r') for i in range(n)]

def test_single_use():
    s,r=store(); assert s.consume(r[0]['receipt_id'])['replay']=='ok'
    assert s.consume(r[0]['receipt_id'])['replay']=='already_used'
    assert s.verify(r[0]['receipt_id'])['ok'] and s.verify_chain()['integrity']=='ok'

def test_truncation_with_the_head_moved_back():
    s,r=store(); s.receipts.pop(s.order.pop()); s.prev=r[1]['hash']
    assert s.verify_chain()['integrity']=='broken'
    with pytest.raises(RuntimeError): s.record(agent='a',action='y',decision='allow',reason='r')

def test_rewrite_with_recomputed_hash():
    s,r=store(); x=s.receipts[r[2]['receipt_id']]; x['decision']='allow'
    x['hash']=h({k:v for k,v in x.items() if k not in ('hash','mac')}); s.prev=x['hash']
    assert not s.verify(x['receipt_id'])['ok'] and s.verify_chain()['integrity']=='broken'

def test_tenants_and_returned_copies():
    s=ReceiptStore(); r=s.record(agent='a',action='x',decision='deny',reason='r',tenant='t1'); i=r['receipt_id']
    for t in (None,'t2'):
        assert not s.verify(i,tenant=t)['ok']
        with pytest.raises(KeyError): s.get(i,tenant=t)
    r['decision']='allow'; assert s.get(i,tenant='t1')['decision']=='deny'

def test_old_copy_needs_the_expected_head():
    s,r=store(); assert s.verify_chain(expected_head=r[2]['hash'])['integrity']=='ok'
    assert s.verify_chain(expected_head='0'*64)['integrity']=='broken'

def test_short_key_refused():
    with pytest.raises(ValueError): ReceiptStore(key=b'short')
