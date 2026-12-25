# topicblast


[![ci](https://github.com/xuange-hu/topicblast/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/topicblast/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/topicblast/releases/tag/v1)

MQTT topic ACL blast-radius verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd topicblast
python -m pip install "topicblast @ git+https://github.com/xuange-hu/topicblast@v1"
python -m topicblast --acl config/example.acl --inventory config/topics.txt
python -m topicblast --acl config/example.acl --format json
python -m topicblast --acl config/example.acl --fail-on critical
```

第一条命令输出：

```text
topicblast report
  rules       : 3
  blast radius: 3/3
  findings    : 3
  [critical] TB001 example.acl:2 write wildcard
             evidence: topic=factory/# | pub
  [high    ] TB002 example.acl:3 broad subscribe wildcard
             evidence: topic=+/status
  [high    ] TB003 example.acl:3 anonymous client allowed
             evidence: client=anonymous topic=+/status
  note: blast radius is measured only against the supplied topic inventory
```

## 设计要点

- MQTT filters are compiled to anchored regex for exact wildcard semantics.
- Blast radius is measured against a concrete topic inventory, not guessed.
- Deny rules shadowed by broader earlier allows are reported with both line numbers.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
