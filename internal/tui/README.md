# mask tui

Dashboard xem nhanh scope + devices + audit log + findings của một MASK
project — chạy qua `mask tui`. Chỉ đọc: không hành động device-wide/gated
nào chạy từ đây (những cái đó vẫn qua `mask setup`/`scan`/`run`/`teardown`
ở CLI, đi qua `internal/core.Gate` như bình thường).

## Yêu cầu

- TTY thật (stdout phải là terminal — chạy trong pipe/CI sẽ bị từ chối với
  gợi ý dùng `mask devices`/`mask report --json` thay thế).
- UTF-8, màn hình tối thiểu **80×24**. Nhỏ hơn sẽ hiện thông báo thay vì vẽ vỡ layout.
- `adb` trong PATH nếu muốn pane Devices có dữ liệu (không bắt buộc để chạy TUI).

## Cài đặt / chạy

```bash
go build -o mask ./cmd/mask
./mask tui --project <ten-project>
```

Không truyền `--project` vẫn chạy được (chỉ pane Devices có dữ liệu; Log/
Findings sẽ nhắc chạy `mask init` trước).

## Phím tắt

| Phím | Hành động |
| --- | --- |
| `↑`/`k`, `↓`/`j` | Di chuyển trong danh sách đang xem (Log hoặc Findings) |
| `Tab` | Chuyển tab Log ↔ Findings |
| `r` | Làm mới devices + audit.log + findings.json ngay |
| `?` | Mở/đóng màn trợ giúp |
| `q`, `Ctrl+C` | Thoát |

Tự làm mới Log/Findings mỗi 5s (phản ánh một `mask setup`/`scan` khác đang
chạy và ghi vào cùng project).

## Tương thích terminal

- Bắt buộc: TTY, UTF-8, 80×24.
- Tăng cường (có thì dùng, không có thì bỏ qua êm): truecolor → 256 màu →
  16 màu → mono, theo `TERM`/`COLORTERM`. Không phụ thuộc màu để truyền
  trạng thái — mọi status luôn có ký hiệu kèm (`✓`/`✗`/`!`/`○`).
- Không dùng mouse; mọi điều hướng là bàn phím.

## Giới hạn đã biết (v0.1)

- **Không có tab Traffic / approval-queue sống.** Mode engine (ssl-unpin
  ladder, W5) và tls-probe (W6) chưa code — CLAUDE.md yêu cầu chốt kiến
  trúc hai phần đó SAU khi W0 (spike tay trên thiết bị thật) xong. Tab
  Traffic hiện placeholder trung thực thay vì giả dữ liệu.
- Approval cho hành động device-wide (cert, proxy) hiện chạy đồng bộ
  trong tiến trình CLI gọi `mask setup`/`teardown` (cờ `--approve`), không
  phải một queue mà TUI (tiến trình khác) có thể duyệt trực tiếp — cần
  agent/MCP (v1.x) hoặc một cơ chế IPC chưa thiết kế ở v0.1.
- Không hỗ trợ BiDi/RTL (không có text tiếng Ả Rập/Hebrew trong dữ liệu
  MASK nên chưa cần).

## Phát triển

```bash
gofmt -l internal/tui
go vet ./internal/tui/...
go test ./internal/tui/...
```

`Update`/`View` là hàm thuần (không I/O) — test bằng cách gửi `tea.Msg`
trực tiếp và so sánh state/chuỗi render (`update_test.go`, `view_test.go`).
Tải dữ liệu (`loadDevices`/`loadLog`/`loadFindings`) nằm trong `commands.go`
dưới dạng `tea.Cmd`, tách khỏi `Update`.
