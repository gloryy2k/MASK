# MASK — hướng dẫn cho agent code (v0.1)

Bạn đang code **MASK v0.1**: một orchestrator CLI viết bằng **Go** cho Android pentest — dựng môi trường, bypass SSL pinning, verify, report. Đây là công cụ kiểm thử bảo mật có chủ quyền; **không** phải malware, **không** hunt 0-day, **không** sinh exploit.

## Đọc trước khi code (bắt buộc)
- **`docs/CONTRACTS.md`** — hợp đồng interface: response envelope, exit code, `--plan`, event schema NDJSON, `project.yaml`/scope, `DeviceCapability`, `module.yaml` + capability classes, `GatedAction` API, `tls-probe`, finding/report + MASTG v2, hợp đồng từng lệnh, safety invariants. **Code THEO file này.**
- **`docs/PLAN.md`** — vì sao, kiến trúc 5 lớp, cấu trúc repo, roadmap, rủi ro xếp hạng, 9 tiêu chí nghiệm thu v0.1.

## Phạm vi v0.1 — ĐỪNG vượt
- Chỉ **Java/OkHttp**; thiết bị **rooted + emulator**; làm **emulator x86_64 trước**, máy thật arm64 follow-on.
- **KHÔNG** non-root/repack (v1.5), **KHÔNG** web dashboard, **KHÔNG** Flutter/RN/Unity.
- Module đầy đủ duy nhất: `ssl-unpin` (root-hide/debugger-off chỉ để stack chung 1 injection).

## Phạm vi v1.x — lớp agent-driving (MCP), quyết định có chủ ý
- v0.1 vốn cấm MCP/agent. Quyết định mở lại: bật **lớp agent-driving qua MCP** (agent cùng máy, khác process — vd Claude Code gọi `mask serve` qua loopback, KHÔNG phải điều khiển từ máy khác qua mạng; không cần TLS/auth mạng).
- Điều kiện bắt buộc trước khi bật: **scope phải cưỡng chế thật** (allowlist, không chỉ self-attest) — xem mục An toàn bên dưới. Không MCP tool nào được chạy nếu điều kiện này chưa xanh.
- Kiến trúc: `mask serve` (daemon dài hạn, 1 Core/project) → MCP server (1 tool = 1 lệnh CLI, theo CONTRACTS §9) + `mask_check_approval` (poll, vì agent không share terminal nên không gõ y/N trực tiếp được) → TUI có thêm view Approvals để người xem/duyệt agent request. Gate/GatedAction/Approver ở `internal/core` **không đổi signature** cho việc này — agent chỉ là actor khác đập vào cùng gate (đúng ý PLAN.md Phần 4).
- Giới hạn biết trước, không phải bug: `tls-probe` vẫn cần người thao tác tay trên app đích trong `window_sec` (CONTRACTS §7) — agent-driving bỏ người khỏi khâu điều phối lệnh, không bỏ được người khỏi UI thiết bị.

## An toàn là yêu cầu cứng (giữ từ v0.1, không hoãn)
- **Approval gate chặn đồng bộ ở Core** cho mọi hành động rủi ro/device-wide (CONTRACTS §6). Default-deny cho capability lạ.
- **Fencing dữ liệu đích**: traffic/log/decompile là `untrusted`, không vào kênh lệnh/hint; không auto-follow URL/exec chuỗi từ đích (§2, §10).
- Scope v0.1 = self-attest + cảnh báo (§3); allowlist cưỡng chế là điều kiện gate của v1.x trước khi bật agent.

## Bắt đầu: W1 (xem CONTRACTS §10 để biết mục nào vào tuần nào)
`cmd/mask` (cobra) + `internal/core` (event bus single-writer, state, command queue, audit NDJSON) + harness `--json`/`--plan` single-path + `internal/core` scope + interface `gate` + lệnh `mask init`, `mask doctor`. Tách `internal/device` thành **interface** để test core với fake device (không cần máy thật).

## Definition of done v0.1
9 tiêu chí nghiệm thu trong PLAN.md. Phần cần máy thật (`setup` cài cert, `tls-probe`) thì viết code + test với `test/fakedevice`; Glory chạy acceptance trên emulator/máy thật.

## Stack & quy ước
- Go (xem `go.mod`; đổi module path nếu cần). cobra (CLI), bubbletea + lipgloss (TUI), zerolog (log), koanf/viper (config).
- Mọi lệnh có `--json` + `--plan`; audit NDJSON luôn bật. argv single-path (`--plan` in đúng argv thực thi — có unit test).
- Mọi schema có `schema_version`; `--json` là hợp đồng, không đổi field im lặng.
- frida-server: bind `127.0.0.1` + adb-forward, random port, teardown khi xong/abort (đừng mở 27042 ra mạng).
- Script Frida: **vendor + ghim sha256** vào repo, KHÔNG auto-fetch Codeshare lúc runtime. Chỗ `<ghim hash>` trong contracts điền khi vendor.
- MASTG map dùng id **v2** (MASTG-TEST-0244/0242…), không dùng id v1.

## Git
Branch từ `main`, commit theo từng tuần (W1…W8). Tự dùng attribution của chính bạn, không copy của ai khác.
