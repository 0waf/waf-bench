# 贡献指南

感谢参与 waf-bench。本仓库只包含可公开的基准框架、目标适配器、schema 与文档；不得提交任何第三方
私有实现、内部路径、真实规则数据或未审核的基准结果。

## 公开边界

- 不提交私有检测核心/规则服务的源码、头文件、内部路径、私有仓库链接或内部域名；
- 不提交第三方语料（BlazeHTTP 等）、第三方 WAF 镜像/发行包、规则目录、生成 Pack 或缓存；
- 不提交密钥、token、凭据、真实用户数据或含主机敏感信息的原始日志；
- 不手写或伪造基准数字；未运行指标必须为 `null` 且标记状态，四目标齐全且证据完整才可标记 complete；
- 修改文档后运行 `bash scripts/check-public-boundary.sh`，确保禁止模式与本地 Markdown 链接检查通过。

## 本地验证

Python 单元测试与校验器不依赖 Docker 或网络：

```bash
python3 -m unittest discover -s tests -p 'test_*.py'
python3 scripts/targetctl.py --help
python3 tools/validate_report.py --help
bash scripts/check-public-boundary.sh
```

在公开 `0waf` module 尚未发布 tag 时，Go 测试通过仓库外临时 `go.work` 引用本仓库与公开
`github.com/0waf/0waf` 检出：

```bash
go test -count=1 ./...
go vet ./...
go build ./...
```

CI（`.github/workflows/ci.yml`）只运行 Go/Python 单元测试、CLI 入口校验与公开边界检查，不运行真实
Docker 对比或下载第三方镜像/语料。

## 提交约定

- 提交信息使用简洁的 Conventional Commits 风格，例如 `feat(bench): ...`、`fix(adapter): ...`；
- 适配器或报告 schema 变更需同步更新测试、schema 与文档；
- 报告只有在审核后才放入 `reports/`，且不得包含未脱敏或不可再分发内容。
