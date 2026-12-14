# topicblast

MQTT topic ACL blast-radius verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd topicblast
python -m pip install -e .
python -m topicblast --acl config/example.acl --inventory config/topics.txt
python -m topicblast --acl config/example.acl --format json
python -m topicblast --acl config/example.acl --fail-on critical
```

## 设计要点

- MQTT filters are compiled to anchored regex for exact wildcard semantics.
- Blast radius is measured against a concrete topic inventory, not guessed.
- Deny rules shadowed by broader earlier allows are reported with both line numbers.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
