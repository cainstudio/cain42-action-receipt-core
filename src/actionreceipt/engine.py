"""Receipts with a keyed MAC, a sealed chain head and single use.

What this proves: a holder of the store key wrote these receipts, in this order, and none was removed from the end.
What it does not prove: that the recorded action happened, or anything against a person who holds the key. To detect a
complete old copy of the store being put back, keep `head` somewhere else and pass it as `expected_head`.
"""
from __future__ import annotations
import copy, hashlib, hmac, json, secrets, threading, time, uuid
from typing import Any, Dict, List, Optional

def _canon(o): return json.dumps(o, sort_keys=True, separators=(',',':'), ensure_ascii=False, allow_nan=False).encode()
def _h(o): return hashlib.sha256(_canon(o)).hexdigest()
ZERO='0'*64

class ReceiptStore:
    def __init__(self, *, key:Optional[bytes]=None):
        if key is not None and (not isinstance(key,bytes) or len(key)<32): raise ValueError('key must be at least 32 bytes')
        self._key=key or secrets.token_bytes(32)
        self._lock=threading.RLock()
        self.receipts: Dict[str,Dict[str,Any]] = {}
        self.order: List[str] = []
        self.prev=ZERO
        self.checkpoint=self._seal()

    def _mac(self, purpose:str, o:Any) -> str: return hmac.new(self._key, purpose.encode()+b'\0'+_canon(o), hashlib.sha256).hexdigest()
    def _seal(self) -> Dict[str,Any]:
        c={'count':len(self.order),'head':self.prev}
        return {**c,'mac':self._mac('checkpoint',c)}

    def _append(self, fields:Dict[str,Any]) -> Dict[str,Any]:
        with self._lock:
            if not self._head_ok(): raise RuntimeError('receipt chain is broken; refusing to extend it')
            body={'receipt_id':'rcpt_'+uuid.uuid4().hex, 'ts':time.time(), **fields, 'prev_hash':self.prev}
            body['hash']=_h(body); body['mac']=self._mac('receipt',body['hash'])
            self.receipts[body['receipt_id']]=body; self.order.append(body['receipt_id']); self.prev=body['hash']
            self.checkpoint=self._seal()
            return copy.deepcopy(body)

    def _head_ok(self) -> bool:
        c=self.checkpoint if isinstance(self.checkpoint,dict) else {}
        want={'count':len(self.order),'head':self.prev}
        last=self.receipts.get(self.order[-1],{}).get('hash') if self.order else ZERO
        return last==self.prev and hmac.compare_digest(str(c.get('mac')),self._mac('checkpoint',want))

    def record(self, *, agent:str, action:str, decision:str, reason:str, inputs:Any=None, outputs:Any=None, policy_id:Optional[str]=None, metadata:Optional[Dict[str,Any]]=None, tenant:Optional[str]=None) -> Dict[str,Any]:
        return self._append({'kind':'decision','tenant':tenant,'agent':agent,'action':action,'decision':decision,'reason':reason,
            'inputs_hash':_h(inputs if inputs is not None else {}),'outputs_hash':_h(outputs if outputs is not None else {}),
            'policy_id':policy_id,'metadata':copy.deepcopy(metadata or {})})

    def _find(self, receipt_id:str, tenant:Optional[str]) -> Optional[Dict[str,Any]]:
        r=self.receipts.get(receipt_id)
        return r if r and r.get('tenant')==tenant else None      # another tenant's receipt looks the same as no receipt

    def get(self, receipt_id:str, *, tenant:Optional[str]=None) -> Dict[str,Any]:
        r=self._find(receipt_id,tenant)
        if not r: raise KeyError('receipt not found')
        return copy.deepcopy(r)

    def _authentic(self, r:Dict[str,Any]) -> bool:
        body={k:v for k,v in r.items() if k not in ('hash','mac')}
        try: return _h(body)==r.get('hash') and hmac.compare_digest(str(r.get('mac')), self._mac('receipt',r['hash']))
        except (TypeError,ValueError): return False

    def verify(self, receipt_id:str, *, tenant:Optional[str]=None) -> Dict[str,Any]:
        r=self._find(receipt_id,tenant)
        if not r: return {'ok':False,'reason':'not found'}
        ok=self._authentic(r) and r.get('receipt_id')==receipt_id and receipt_id in self.order
        return {'ok':ok,'receipt_id':receipt_id,'hash':r.get('hash')}

    def verify_chain(self, *, expected_head:Optional[str]=None) -> Dict[str,Any]:
        with self._lock:
            prev=ZERO
            for i,rid in enumerate(self.order):
                r=self.receipts.get(rid)
                if not r: return {'integrity':'broken','index':i,'reason':'missing receipt'}
                if r.get('prev_hash')!=prev: return {'integrity':'broken','index':i,'reason':'prev_hash'}
                if not self._authentic(r): return {'integrity':'broken','index':i,'reason':'hash or mac'}
                prev=r['hash']
            if prev!=self.prev or not self._head_ok(): return {'integrity':'broken','index':len(self.order),'reason':'sealed head does not match: truncated or replaced'}
            if len(self.receipts)!=len(self.order): return {'integrity':'broken','index':len(self.order),'reason':'receipt outside the chain'}
            if expected_head is not None and prev!=expected_head: return {'integrity':'broken','index':len(self.order),'reason':'head differs from the expected head'}
            return {'integrity':'ok','count':len(self.order),'head':prev}

    def consume(self, receipt_id:str, *, tenant:Optional[str]=None) -> Dict[str,Any]:
        """Use a receipt once. The use is itself a chained receipt, so it cannot be removed unnoticed."""
        with self._lock:
            r=self.get(receipt_id,tenant=tenant); v=self.verify(receipt_id,tenant=tenant)
            if self.verify_chain()['integrity']!='ok' or not v['ok']: return {'receipt':r,'verification':{**v,'ok':False},'replay':'mismatch'}
            if r.get('kind')!='decision': return {'receipt':r,'verification':v,'replay':'not_usable'}
            if any(x.get('kind')=='use' and x.get('used')==receipt_id for x in self.receipts.values()): return {'receipt':r,'verification':v,'replay':'already_used'}
            self._append({'kind':'use','tenant':tenant,'used':receipt_id})
            return {'receipt':r,'verification':v,'replay':'ok'}

    replay=consume      # 0.1.0 name. It now works once per receipt; use verify() for a read-only check.
