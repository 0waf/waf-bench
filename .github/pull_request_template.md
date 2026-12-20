## 变更说明

<!-- 描述目标、行为变化与影响范围。 -->

## 验证

- [ ] 已运行 `python3 -m unittest discover -s tests -p 'test_*.py'`
- [ ] 已运行 Go 测试、`go vet` 与 `go build`（使用公开 `0waf` 模块）
- [ ] 已运行 `bash scripts/check-public-boundary.sh`
- [ ] 未提交语料、第三方镜像/发行包、真实规则、生成 Pack、密钥或未审核的基准数值
- [ ] 报告/适配器改动保持精确版本、digest 与 SHA-256 证据，不以占位值标记 complete

## 关联 Issue

<!-- 如适用，填写 Issue 编号。 -->
