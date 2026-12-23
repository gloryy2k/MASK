# MASK

Orchestrator CLI (Go) cho pentest Android có chủ quyền: dựng môi trường, bypass
SSL pinning, verify bằng chứng, xuất report — một lệnh thay vì làm tay từng
bước mỗi lần. **Không phải malware, không hunt 0-day, không sinh exploit.**

Phạm vi v0.1: **chỉ Java/OkHttp, rooted + emulator x86_64** (máy thật arm64 là
follow-on). Đọc kỹ [`docs/CLAUDE.md`](docs/CLAUDE.md) trước khi đụng vào code —
đó là hợp đồng giữ cho tool này an toàn.

## Vì sao

Mỗi lần pentest Android lại mất hàng giờ làm tay: cài cert hệ thống, dò đúng
bản frida-server theo abi/Android version, bypass pinning, rồi chứng minh
traffic thật sự đã giải mã (chứ không phải tưởng tượng). MASK gom việc đó vào
`setup → scan → run → report → teardown`.

## Bắt đầu nhanh

```powershell
go build -o mask.exe ./cmd/mask

.\mask.exe doctor                                    # kiem dependency host
.\mask.exe init my-project --package com.acme.bank --device emulator-5554
.\mask.exe setup --project my-project --ca-cert path\to\ca.pem --proxy-addr 10.0.2.2:8899 --approve
.\mask.exe scan com.acme.bank --project my-project
.\mask.exe run com.acme.bank --project my-project --target-hosts api.acme.com
.\mask.exe report com.acme.bank --project my-project --format md
.\mask.exe teardown --project my-project --revert-cert --revert-proxy --approve
```

Mọi lệnh có `--json` (máy đọc được) và `--plan` (in đúng argv sẽ chạy, không
đụng thiết bị). Audit NDJSON luôn bật, nằm ở `~/.mask/projects/<name>/audit.log`.

Muốn xem dashboard thời gian thực (device/log/findings/traffic): `mask tui`.

## Kiến trúc (rất gọn)

```
cmd/mask/        entrypoint (cobra) — mỗi lệnh 1 file
internal/core/   event bus, scope, approval gate, --plan harness
internal/device/ adapter adb/frida (interface — test bằng test/fakedevice)
internal/binmgr/ quản lý frida-server (tải/push/run/teardown)
internal/modes/  mode engine: module.yaml, ladder, "nhớ theo app"
internal/verify/ tls-probe — differential, host-scoped, multi-signal
internal/scan/   triage manifest/NSC/framework (tự viết AXML decoder)
internal/report/ findings + report md/json/html, map MASTG v2
internal/safety/ fencing untrusted, redact, argv single-path
internal/tui/    dashboard (bubbletea)
modules/         module vendor (JS pinned sha256, không auto-fetch runtime)
tools/mitmproxy/ addon ghi bằng chứng flow cho tls-probe
```

Chi tiết đầy đủ: [`docs/CONTRACTS.md`](docs/CONTRACTS.md) (hợp đồng interface,
schema, exit code) và [`docs/PLAN.md`](docs/PLAN.md) (vì sao, roadmap, rủi ro).

## An toàn (cứng, không tắt được)

- **Approval gate** chặn đồng bộ mọi hành động rủi ro/device-wide (cài cert,
  set proxy, inject script tuỳ ý) — duyệt từng cái, không batch "approve all".
  Capability lạ → default-deny.
- **Fencing**: dữ liệu từ đích (traffic, log, decompile) luôn `untrusted`,
  không bao giờ chảy vào kênh lệnh/hint; không auto-follow URL/exec chuỗi lấy
  từ đích — có test cấu trúc chặn package `safety` import `net`/`os/exec`.
- frida-server chỉ bind `127.0.0.1` + adb-forward, port ngẫu nhiên, teardown
  khi xong — không bao giờ mở 27042 ra mạng.
- Scope v0.1 là self-attest + cảnh báo (chưa enforce cứng) — đọc kỹ
  [`docs/CONTRACTS.md`](docs/CONTRACTS.md) §3 trước khi dùng ngoài phạm vi của
  chính bạn.

## Hiện trạng

W1–W8 (khung, device probe, setup/teardown, scan, mode engine, tls-probe,
report, TUI) đã xong, build/vet/test xanh. Phần chưa làm được vì cần thiết bị
thật ổn định: chạy `ssl-unpin` + `tls-probe` thành công trên ≥3 app thật (code
đã sẵn, chỉ còn chạy tay để lấy bằng chứng). Xem `docs/PLAN.md` phần tiêu chí
nghiệm thu để biết chính xác còn thiếu gì.

## License

Tool cá nhân, không phát hành — không có license riêng cho repo. Thư mục
`modules/ssl-unpin/modes/` vendor script từ
[httptoolkit/frida-interception-and-unpinning](https://github.com/httptoolkit/frida-interception-and-unpinning)
(**AGPL-3.0-or-later** — xem `modules/ssl-unpin/modes/NOTICE.md`), hash-pinned
trong `module.yaml`; license đó vẫn áp dụng riêng cho phần script vendor đó.
