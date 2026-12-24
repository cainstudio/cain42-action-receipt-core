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

## Security fixes, 24 December 2026

Answers findings RC-01 to RC-04 of the second Grokbot audit. Found by an outside tool, fixed and tested by CAIN; **nobody outside CAIN has checked the fixes.** Versions before this one have the defects.

- Receipts carry an HMAC made with the store key, and the chain head is sealed: a rewritten, removed or added receipt is detected by anyone holding the key. Pass `ReceiptStore(key=...)` (32 bytes or more) to verify across restarts.
- **Changed behaviour:** `replay()` is now `consume()` and works once per receipt. Use `verify()` for a read-only check.
- Receipts can belong to a tenant; another tenant gets "not found".

Limits: whoever holds the key can still make receipts. To detect an old complete copy being put back, store the head elsewhere and pass it as `expected_head`. A receipt records a claim, not proof that the action happened.

The attacks are kept as tests in `tests/test_second_audit.py`.
