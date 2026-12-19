from __future__ import annotations
import hashlib, json, time, uuid
from typing import Any, Dict, List, Optional

def _canon(o): return json.dumps(o, sort_keys=True, separators=(',',':'), ensure_ascii=False).encode()
def _h(o): return hashlib.sha256(_canon(o)).hexdigest()

class ReceiptStore:
    def __init__(self):
        self.receipts: Dict[str,Dict[str,Any]] = {}
        self.order: List[str] = []
        self.prev='0'*64

    def record(self, *, agent:str, action:str, decision:str, reason:str, inputs:Any=None, outputs:Any=None, policy_id:Optional[str]=None, metadata:Optional[Dict[str,Any]]=None) -> Dict[str,Any]:
        rid='rcpt_'+uuid.uuid4().hex[:16]
        body={
            'receipt_id':rid,'ts':time.time(),'agent':agent,'action':action,'decision':decision,'reason':reason,
            'inputs_hash':_h(inputs if inputs is not None else {}),'outputs_hash':_h(outputs if outputs is not None else {}),
            'policy_id':policy_id,'metadata':metadata or {},'prev_hash':self.prev
        }
        body['hash']=_h(body)
        self.receipts[rid]=body; self.order.append(rid); self.prev=body['hash']
        return dict(body)

    def get(self, receipt_id:str) -> Dict[str,Any]:
        r=self.receipts.get(receipt_id)
        if not r: raise KeyError('receipt not found')
        return dict(r)

    def verify(self, receipt_id:str) -> Dict[str,Any]:
        r=self.receipts.get(receipt_id)
        if not r: return {'ok':False,'reason':'not found'}
        body={k:v for k,v in r.items() if k!='hash'}
        return {'ok': _h(body)==r['hash'], 'receipt_id':receipt_id, 'hash':r['hash']}

    def verify_chain(self) -> Dict[str,Any]:
        prev='0'*64
        for i,rid in enumerate(self.order):
            r=self.receipts[rid]
            body={k:v for k,v in r.items() if k!='hash'}
            if body.get('prev_hash')!=prev: return {'integrity':'broken','index':i,'reason':'prev_hash'}
            if _h(body)!=r['hash']: return {'integrity':'broken','index':i,'reason':'hash'}
            prev=r['hash']
        return {'integrity':'ok','count':len(self.order),'head':prev}

    def replay(self, receipt_id:str) -> Dict[str,Any]:
        r=self.get(receipt_id)
        v=self.verify(receipt_id)
        return {'receipt':r,'verification':v,'replay':'ok' if v['ok'] else 'mismatch'}
