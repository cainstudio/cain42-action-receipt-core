# Action Receipt Core (Open Core)

Hash-chained action/decision receipts for AI agents. Record agent/action/decision/reason/input-output hashes, verify integrity, replay receipts.

## Use
```python
from actionreceipt import ReceiptStore
s=ReceiptStore()
r=s.record(agent='coder', action='shell', decision='deny', reason='destructive', inputs={'cmd':'rm -rf /'})
print(s.verify(r['receipt_id']))
print(s.verify_chain())
```

Apache-2.0. CAIN-42 STATUS: AGI NOT ESTABLISHED · RSI EXPERIMENTAL.
