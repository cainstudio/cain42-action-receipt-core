from actionreceipt.engine import ReceiptStore

def test_record_verify_replay():
    s=ReceiptStore()
    r=s.record(agent='a',action='shell',decision='deny',reason='bad',inputs={'cmd':'rm -rf /'})
    assert r['receipt_id'].startswith('rcpt_')
    assert s.verify(r['receipt_id'])['ok'] is True
    rep=s.replay(r['receipt_id'])
    assert rep['replay']=='ok'


def test_chain_and_tamper():
    s=ReceiptStore()
    for i in range(100):
        s.record(agent='a',action='x',decision='allow',reason='ok',inputs={'i':i})
    assert s.verify_chain()['integrity']=='ok'
    rid=s.order[10]
    s.receipts[rid]['decision']='deny'
    assert s.verify(rid)['ok'] is False
    assert s.verify_chain()['integrity']=='broken'


def test_stress():
    s=ReceiptStore()
    ids=[]
    for i in range(2000):
        ids.append(s.record(agent=f'a{i%3}',action='act',decision='allow',reason='r',inputs={'i':i})['receipt_id'])
    assert s.verify_chain()=={'integrity':'ok','count':2000,'head':s.prev}
    assert all(s.verify(i)['ok'] for i in ids[::200])
