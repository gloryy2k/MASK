# MASK v0.1 — Interface Contracts (spec cho agent code)

Dec 7, 2026 · @Quang Vinh · spec để agent code thẳng, kèm [kế hoạch & review](https://claude.ai/artifact/VsbkNWmaNTGZemiav2oi4k)

## 1. Nguyên tắc chung, envelope & exit code

Mục tiêu của spec này: một agent (hoặc bạn) code thẳng mà không phải đoán. Mọi schema ở đây là **hợp đồng ổn định**: thay đổi phải tăng `schema_version`.

**Ba kênh output, một nguồn sự thật:**

- **stdout, tty** → human (màu, biểu tượng ✓✗○▶). Không tool nào *chỉ* tồn tại ở dạng in text.
- **stdout, `--json`** → đúng **một** JSON object (envelope dưới), newline cuối. Không in gì khác ra stdout.
- **`--json-lines` / audit** → NDJSON event stream (Mục 2) ra `stderr` và/hoặc file `audit.log`. CI đọc theo dòng.

**Response envelope** (mọi lệnh `--json` trả đúng shape này):

```json
{
  "schema_version": "0.1",
  "command": "run",
  "run_id": "r7",
  "ok": true,
  "data": { },
  "warnings": [ { "code": "scope.soft_violation", "msg": "..." } ],
  "error": null
}
```

- `ok=false` → `error` khác null: `{ "code": "frida.version_mismatch", "msg": "...", "where": "binmgr", "hint": "..." }`. `data` có thể vẫn mang phần làm được.
- `run_id` có cho lệnh sinh ra một run (`run`, `mode`, `setup`, `scan`); null cho lệnh thuần đọc (`devices`, `doctor`).
- `warnings` luôn là mảng (có thể rỗng). `error.code`/`warning.code` dùng namespace chấm: `<area>.<slug>`.

**Exit code** (phân biệt để CI/agent nhánh được):

| code | ý nghĩa |
| --- | --- |
| 0 | ok |
| 1 | lỗi chung / runtime |
| 2 | sai cú pháp hoặc thiếu dependency (`doctor` fail) |
| 3 | bị từ chối bởi gate / scope (approval denied, ngoài scope) |
| 4 | lỗi thiết bị / kết nối (adb, frida-server) |
| 5 | hoàn thành một phần / verify-failed (vd tls-probe `unknown`) |
| 6 | ngoài khả năng (app hardened / framework chưa hỗ trợ) |

**`--plan` (single-path):** mọi lệnh chạm thiết bị nhận `--plan`. Code dựng argv MỘT lần; nếu `--plan` thì in rồi dừng, không thì in rồi exec **đúng argv đó**. Output `--plan --json`:

```json
{ "schema_version":"0.1", "command":"setup", "dry_run": true,
  "steps": [
    { "n":1, "desc":"probe abi", "argv":["adb","-s","emulator-5554","shell","getprop","ro.product.cpu.abi"], "capability":"device.read" },
    { "n":2, "desc":"install system CA", "argv":["su","-c","cp ... /apex/com.android.conscrypt/cacerts/9a1c4f0e.0"], "capability":"device.wide.cert", "gated": true }
  ] }
```

Invariant: chuỗi `argv` trong `--plan` **bằng byte** với argv thực thi (unit test bắt buộc, Mục 10).

## 2. Event schema (NDJSON — event bus)

Một dòng = một event JSON. Tất cả subscriber (TUI, audit file, MCP progress sau này) nghe cùng luồng này → không lệch trạng thái. Core là **single-writer**; mọi event qua `bus.Publish(ev)`.

**Field chung (mọi event):**

```json
{ "v":1, "ts":"2026-12-07T14:22:04.512Z", "run_id":"r7", "seq":42,
  "actor":"agent", "type":"error", "project":"acme-banking-2026" }
```

- `seq` tăng đơn điệu trong 1 run (dựng lại thứ tự). `actor` ∈ `human|agent|system`. `ts` RFC3339 UTC milli.
- Field riêng theo `type` nằm phẳng ở top-level (không lồng `data`), để grep/jq dễ.

**Danh sách `type` v0.1 + payload riêng:**

```json
{"type":"action.started", "action":"ssl-unpin", "target":"com.acme.bank", "mode":"auto"}
{"type":"agent.intent",    "text":"unpin de bat traffic login"}
{"type":"step",            "i":2, "n":4, "name":"attach frida", "status":"running"}
{"type":"progress",        "pct":50, "note":"inject stack"}
{"type":"mode.try",        "module":"ssl-unpin", "mode":"frida-multi", "rung":1}
{"type":"mode.result",     "module":"ssl-unpin", "mode":"frida-multi", "ok":false}
{"type":"error",           "where":"mode:frida-multi", "code":"unpin.pin_active", "msg":"pinning van active", "stderr":"...", "hint":"fallback->zygisk-trustmgr"}
{"type":"finding",         "id":"MASTG-TEST-0244", "status":"fail", "host":"api.acme.com"}
{"type":"approval.requested", "approval_id":"ap1", "title":"install system CA", "capability":"device.wide.cert", "device_wide":true, "argv":["su","-c","..."]}
{"type":"approval.resolved",  "approval_id":"ap1", "decision":"approve", "by":"human"}
{"type":"scope.violation", "requested":"com.evil.app", "allow":["com.acme.bank"], "enforced":false}
{"type":"action.done",     "action":"ssl-unpin", "status":"ok", "mode_used":"zygisk-trustmgr"}
{"type":"flow",            "origin":"target", "trust":"untrusted", "host":"api.acme.com", "method":"POST", "path":"/login", "status":200, "req_bytes":180, "resp_bytes":512, "tls":"1.3", "decrypted":true, "evidence_ref":"evidence/r7-api.pcap#12"}
```

- `error` LUÔN có `where` + `hint`; `stderr` là của binary được bao bọc. `hint` sinh từ code của MASK, **không phải stdout/stderr nguyên văn của đích** (Mục 10).
- `scope.violation.enforced=false` ở v0.1 (self-attest) → TUI bắt xác nhận; sẽ thành `true` ở v1.x khi allowlist cưỡng chế.

**Fencing dữ liệu đích:** bất kỳ nội dung từ app đích (traffic body, logcat, chuỗi decompile) không bao giờ nằm trực tiếp trong field văn bản của event. Nó đi trong một bao riêng, đánh dấu untrusted, có cap độ dài:

```json
{"type":"sample", "origin":"target", "trust":"untrusted",
 "kind":"http_body", "host":"api.acme.com", "bytes":180,
 "redacted":true, "value":"<=512B đã redact token>"}
```

Agent nhận `sample` như DỮ LIỆU, không bao giờ như lệnh. Quy tắc này là invariant code, không phải quy ước (Mục 10).

**`flow` vs `sample`:** `flow` là *metadata* một request đã quan sát (host/method/path/status/size/tls/decrypted) — đủ để TUI tab Traffic và report dựng danh sách flow và để tls-probe tính `s1_decrypt`; nó KHÔNG mang body. `sample` mới là nơi chứa *nội dung* từ đích (body, chuỗi) — luôn redact + cap. Cả hai đều `origin:target, trust:untrusted` và nằm trong fence: không field nào của `flow`/`sample` được chảy vào `error.hint`, `agent.intent` hay kênh lệnh (invariant Mục 10). Thêm `flow` là thay đổi *additive* của event `v:1` (không bump major).

## 3. project.yaml & scope model (v0.1: self-attest + warning)

Project = 1 thư mục `~/.mask/projects/<name>/`. `mask init` tạo `project.yaml` trước mọi lệnh chạm thiết bị.

```yaml
schema_version: "0.1"
name: acme-banking-2026
target:
  package: com.acme.bank         # app-scoped: lệnh thao tác app phải khớp
  version_name: "4.2.1"
scope:
  mode: self-attest              # v0.1; "enforced" ở v1.x
  authorized: true               # người dùng tự khai
  allow_packages: [com.acme.bank]
  allow_devices: [Pixel7-ab12cd, emulator-5554]
  note: "PO #1234, test tới 2026-12-31"
  expires: "2026-12-31"
device: emulator-5554
profile: default-dynamic
```

**Phân biệt 2 loại hành động (quyết định cách scope + gate xử):**

| Loại | Ví dụ | Kiểm scope theo | v0.1 |
| --- | --- | --- | --- |
| **app-scoped** | inject, unpin, scan 1 app | `allow_packages` | khớp → chạy; lệch → `warnings[scope.soft_violation]` + bắt xác nhận (exit 3 nếu từ chối) |
| **device-scoped** | system CA, global proxy, cài module Magisk | `allow_devices` + LUÔN gated | gate chặn (Mục 6), dù scope khớp |

**Hàm kiểm (v0.1):**

```go
// trả (allowed, needsConfirm, reason)
func (s Scope) CheckPackage(pkg string) (bool, bool, string) {
    if contains(s.AllowPackages, pkg) { return true, false, "" }
    // self-attest: không chặn cứng, nhưng bắt xác nhận tường minh
    return true, true, "pkg ngoai allow_packages"
}
```

Phát `scope.violation{enforced:false}` khi `needsConfirm`. **V1.x đổi 1 dòng:** `mode: enforced` → `CheckPackage` trả `(false, _, ...)` → Core từ chối trước khi tạo action; điều kiện gate của v1.x trước khi bật agent/MCP.

## 4. DeviceCapability (output của probe)

Mỗi tín hiệu có `confidence` riêng; một tín hiệu mơ hồ KHÔNG fail cả probe. Kết quả cache theo `fingerprint`, re-probe sau reboot.

```go
type Confidence string // "high" | "medium" | "low" | "unknown"

type Signal struct {
    Value      any        `json:"value"`
    Confidence Confidence `json:"confidence"`
    Source     string     `json:"source"` // vd "magisk --sqlite", "getprop"
}

type DeviceCapability struct {
    Serial      string  `json:"serial"`
    Fingerprint string  `json:"fingerprint"`      // ro.build.fingerprint
    Kind        string  `json:"kind"`             // "real" | "emulator"
    ABI         Signal  `json:"abi"`              // arm64-v8a | x86_64 | ...
    AndroidAPI  Signal  `json:"android_api"`      // 33, 34, 35
    PageSize    Signal  `json:"page_size_kb"`     // 4 | 16
    MTE         Signal  `json:"mte"`              // bool (ARMv9)
    Root        Signal  `json:"root"`             // "magisk" | "kernelsu" | "apatch" | "none"
    RootVersion Signal  `json:"root_version"`
    Zygisk      Signal  `json:"zygisk"`           // "on" | "off" | "zygisknext" | "unknown"
    Denylist    Signal  `json:"denylist"`         // "enforce" | "off" | "shamiko" | "unknown"
    SuToShell   Signal  `json:"su_to_shell"`      // adb shell có lấy được su không
    Overrides   map[string]any `json:"overrides"`  // người dùng ghi đè thủ công
    ProbedAt    string  `json:"probed_at"`
}
```

Ví dụ `mask devices --json` (phần `data.devices[0]`):

```json
{ "serial":"emulator-5554", "kind":"emulator",
  "abi":{"value":"x86_64","confidence":"high","source":"getprop"},
  "android_api":{"value":35,"confidence":"high","source":"getprop"},
  "page_size_kb":{"value":4,"confidence":"high","source":"getconf"},
  "root":{"value":"magisk","confidence":"high","source":"magisk -v"},
  "zygisk":{"value":"on","confidence":"medium","source":"magisk --sqlite"},
  "denylist":{"value":"unknown","confidence":"low","source":""} }
```

**Quy tắc dùng:** mode engine lọc mode khả thi theo capability có `confidence >= medium`; cái `unknown` → hỏi/ghi đè, không tự loại. `abi` sai = frida-server sai → `binmgr` lấy `abi` trước khi tải. Emulator x86_64 (ưu tiên v0.1) thường `page_size=4`, `mte=false`, và cert cài bằng `remount` → nhánh đơn giản; nhưng nhiều app hardened từ chối emulator nên vẫn cần nhánh máy thật sớm.

## 5. module.yaml manifest + capability classes

Module = thư mục có `module.yaml` + `modes/*.js`. Thêm module KHÔNG sửa core. **Mỗi mode khai `capabilities` — gate phân loại theo đây, không theo tên mode** (Mục 6).

```yaml
schema_version: "0.1"
module: ssl-unpin
summary: Vô hiệu SSL/TLS certificate pinning
mastg: [MASTG-TEST-0244]          # v2 atomic test
masvs: MASVS-NETWORK-2
frameworks: [java, okhttp]        # v0.1 chỉ Java/OkHttp
requires:
  frida: optional
  root: optional
verify: tls-probe                 # Mục 7
modes:                            # xếp theo thang leo dần (rung thấp trước)
  - id: frida-multi
    rung: 1
    needs: [frida]
    launch: spawn                 # spawn|attach — pinning ở Application.onCreate/static init cần spawn-gating (frida -f)
    stealth: medium
    script: modes/frida-multi.js
    sha256: "<ghim hash>"          # vendored, verify trước khi inject
    capabilities: [frida.inject]
  - id: zygisk-trustmgr
    rung: 2
    needs: [root, zygisk]
    launch: attach                # module đã hook sẵn từ zygote → attach đủ
    stealth: high
    capabilities: [frida.inject, device.module_cfg]
  - id: objection
    rung: 1
    needs: [frida]
    launch: spawn
    stealth: low
    optional: true                # kéo lại coupling frida-python (Phần 2) → KHÔNG trong ladder mặc định; chỉ khi user bật + có venv
    capabilities: [frida.inject]
```

**Capability classes (danh sách đóng — gate dùng để phân loại):**

| capability | nghĩa | gated v0.1 | scope |
| --- | --- | --- | --- |
| `device.read` | đọc getprop/ps/pm | không | app/none |
| `frida.inject` | inject script đã ghim hash | không (script vendored) | app |
| `frida.inject_custom` | inject script do user/agent cung cấp | **có** | app |
| `device.module_cfg` | bật/tắt Zygisk denylist, Shamiko | **có** | device |
| `device.wide.cert` | cài/gỡ system CA | **có** | device |
| `device.wide.proxy` | global proxy | **có** | device |
| `apk.modify` | repack/resign (v1.5) | **có** | app |
| `fs.delete` | xóa file trên thiết bị | **có** | device |
| `net.egress` | gửi dữ liệu ra host ngoài | **có** | — |

**Invariant:** capability không nằm trong danh sách này → gate coi là **default-deny** (Mục 6). Thêm capability mới = thêm vào bảng + phân loại gated, không được để trống.

## 6. Approval gate / GatedAction API

Mọi hành động chạm thiết bị đi qua `gate.Execute(action)`. Gate phân loại theo `capabilities`, **default-deny**, chặn đồng bộ. Áp cho cả người lẫn agent (actor là field của action).

```go
type GatedAction struct {
    Actor        string   // "human" | "agent"
    Capabilities []string // từ manifest mode / chỗ gọi
    Target       string   // package hoặc "device:<serial>"
    Argv         []string // đúng argv sẽ exec (= --plan)
    Title        string   // hiển cho người duyệt
    Run          func() error
}

type Decision string // "allow" | "deny" | "timeout"

// Execute chặn cho đến khi quyết định xong. Trả ErrDenied nếu không được duyệt.
func (g *Gate) Execute(ctx context.Context, a GatedAction) error
```

**Luồng quyết định (theo thứ tự):**

1. Phân loại: có capability nào `gated=true` (Mục 5) không? Capability lạ (không trong bảng) → **deny luôn**.
2. Scope: `device.wide.*` kiểm `allow_devices`; app-scoped kiểm `allow_packages` (Mục 3).
3. Nếu không gated → chạy ngay, phát event.
4. Nếu gated → phát `approval.requested` (kèm `argv` thật) và **chặn**. Người duyệt qua TUI/CLI. Mặc định **deny**; timeout → deny.
5. Lớp phá hoại (`device.wide.*`, `apk.modify`, `fs.delete`, `net.egress`) **không cho batch "approve all"** — duyệt từng cái.
6. Duyệt → `a.Run()`; phát `approval.resolved` + `action.done`.

**Approval request/response (JSON, cho MCP v1.x + TUI):**

```json
{ "approval_id":"ap1", "title":"cài Burp CA làm system cert",
  "capabilities":["device.wide.cert"], "device_wide":true,
  "target":"device:emulator-5554", "actor":"agent",
  "argv":["su","-c","cp ... /apex/com.android.conscrypt/cacerts/9a1c4f0e.0"],
  "batchable": false }
// response:
{ "approval_id":"ap1", "decision":"allow", "by":"human" }
```

**Agent (v1.x) qua MCP:** tool call mang hành động gated sẽ **không return** cho đến khi duyệt, hoặc return `{status:"pending_approval", approval_id}` và agent phải chời — không được coi là đã làm. Đây là điểm khiến kháng prompt-injection: dù injection bảo "cài cert trên X", X ngoài scope hoặc người không duyệt → không chạy.

## 7. tls-probe spec (verify unpin)

Điểm cốt tử (rủi ro #1). KHÔNG bao giờ là "200 OK". Differential + host-scoped + đa tín hiệu + confidence.

**Input:**

```json
{ "package":"com.acme.bank", "run_id":"r7",
  "target_hosts":["api.acme.com","auth.acme.com"],   // từ scan (endpoint hardcode)
  "baseline": { "captured": true },                   // đã chạy baseline KHÔNG unpin (1 lần chạy tay trước)
  "driven_by": "human",                               // v0.1 không có UI automation: người bấm luồng app trong cửa sổ
  "window_sec": 20 }
```

**Tín hiệu (mỗi host, trong `window_sec` sau khi app chạy luồng):**

| tín hiệu | đo bằng | ý nghĩa |
| --- | --- | --- |
| `s1_decrypt` | proxy thấy request đã giải mã tới host đích | bằng chứng chính |
| `s2_no_pin_err` | không còn `SSLPeerUnverified`/`javax.net.ssl.*` cho PID trong logcat | loại false-negative — **best-effort**: nhiều app nuốt exception hoặc obfuscate tên class, nên *vắng s2 là bình thường kể cả khi đã unpin* → không bao giờ dùng *vắng s2* làm bằng chứng pinning còn sống |
| `s3_app_progress` | app không crash, tiến trạng thái (yếu, phụ) | chỉ dùng hỗ trợ |

`driven_by: human` (v0.1): probe chỉ chấm trên những host mà app *thực sự gọi* trong `window_sec` — người vận hành phải bấm luồng (login…) trong cửa sổ đó. Host đích không được gọi → `unknown`, không phải fail.

**Differential:** so với baseline — host đích ở baseline phải KHÔNG `s1_decrypt` (hoặc có pin error). `delta` mới tính.

**Mức confidence (quy tắc cố định):**

- `verified(high)` = `s1_decrypt` + (`s2_no_pin_err` HOẶC `s3_app_progress`), và baseline trước đó KHÔNG decrypt (delta dương).
- `likely(medium)` = chỉ `s1_decrypt`, không đủ baseline/tín hiệu phụ.
- `unknown` = không quan sát host đích (app chưa gọi / chỉ thấy host khác). **KHÔNG phải thất bại, cũng không phải thành công.**

**Output:**

```json
{ "overall":"verified", "confidence":"high",
  "per_host":[
    {"host":"api.acme.com","result":"verified","confidence":"high",
     "signals":{"s1_decrypt":true,"s2_no_pin_err":true,"s3_app_progress":true},
     "evidence":"evidence/r7-api.pcap"},
    {"host":"auth.acme.com","result":"unknown","confidence":"low",
     "signals":{"s1_decrypt":false}} ],
  "note":"chỉ tuyên unpin cho host đã verified; KHÔNG suy ra toàn app" }
```

`overall` = `verified` nếu ≥1 host `verified`; `unknown` nếu không host nào quan sát được → mode engine coi là **chưa thành công**, leo rung tiếp (exit 5 nếu hết rung).

## 8. Finding, findings.json & MASTG v2 map

**Finding object** (ghi vào `findings.json`, phát qua event `finding`):

```json
{ "id":"f-0001",
  "mastg_test":"MASTG-TEST-0244", "mastg_tech":["MASTG-TECH-0098"],
  "maswe":"MASWE-0047", "masvs":"MASVS-NETWORK-2",
  "title":"pinning bị bypass bằng zygisk-trustmgr",
  "status":"fail",                 // fail(control yếu) | pass | warn | na
  "severity":"high",               // info|low|medium|high|critical — mặc định theo bảng MASTG map, chỉnh tay được
  "confidence":"high",
  "actor":"agent",
  "host":"api.acme.com",
  "evidence":["evidence/r7-api.pcap"],
  "recommendation":"pin intermediate CA + attestation phía server",
  "created_at":"2026-12-07T14:22:07Z" }
```

- `status` theo góc độ *control*: pinning bị bypass → control NETWORK-2 **fail**. `actor` ghi ai tạo (người hay agent).
- `evidence[]` là path tương đối trong project (không nhúng bytes).

**mastg/ bảng map (dữ liệu, YAML/JSON):** chuỗi MASVS → MASWE → MASTG. Map bằng test-id **v2**, không dùng id v1 (0213/0062/0105/0220 đã lỗi thời).

```yaml
- test: MASTG-TEST-0244
  title: Missing Certificate Pinning in Network Traffic
  maswe: MASWE-0047
  masvs: MASVS-NETWORK-2
  tech: [MASTG-TECH-0098]
  module: ssl-unpin
  severity: high         # mặc định; report có thể chỉnh theo ngữ cảnh app
- test: MASTG-TEST-0242
  title: Missing Certificate Pinning in Network Security Configuration
  maswe: MASWE-0047
  masvs: MASVS-NETWORK-2
  module: scan           # phát hiện tĩnh (parse NSC XML)
  severity: medium
```

**report output:** `report --format json` trả envelope với `data`:

```json
{ "project":"acme-banking-2026",
  "masvs_summary":{"MASVS-NETWORK-2":"fail","MASVS-NETWORK-1":"warn"},
  "findings":[ /* finding object */ ],
  "checklist":[{"masvs":"MASVS-NETWORK-2","status":"fail","tests":["MASTG-TEST-0244"]}] }
```

`--format md|html` render từ cùng data này. Nhãn framework coverage (java/flutter/…) và cờ RASP/Play-Integrity từ `scan` cũng vào report để đặt kỳ vọng trung thực.

## 9. Hợp đồng từng lệnh v0.1

Mọi lệnh: `--json`, `--device <serial>`, `--project <name>`. Lệnh chạm thiết bị thêm `--plan`. `data` dưới đây là phần `data` của envelope (Mục 1).

**`mask init <name> --package <pkg> --device <serial>`** — tạo project + scope. `data`: `{project, path, scope}`. Exit 0 / 2. Không chạm thiết bị.

**`mask doctor`** — kiểm dependency. `data`: `{deps:[{name,required,present,version,hint}], issues:N}`. Exit 0 (đủ) / 2 (thiếu). Không event.

**`mask devices`** — liệt kê + probe. `data`: `{devices:[DeviceCapability]}` (Mục 4). Exit 0 / 4 (không thấy adb device).

**`mask setup`** — probe + frida-server + CA system + proxy. Events: `step` (4 bước), `approval.requested` (cài cert, `device.wide.cert`). `data`: `{frida:{version,abi,running,port}, cert:{installed, method, verified, verified_via}, proxy:{addr,on}, elapsed_ms}`. `cert.method` ∈ `remount` (emulator x86_64 `-writable-system` — đơn giản, không Magisk/APEX) | `module` | `bind-mount` (máy thật, branch theo Android 10–15, APEX Conscrypt). `cert.verified_via` ∈ `chrome` | `curl-test-app` — **kênh pinning-free** (KHÔNG dùng app đích để xác nhận, vì nó có pinning): tách bạch "cert đã thành system cert" với "cert được app đích tin" (cái sau là việc của tls-probe). Exit 0 / 3 (cert bị deny → setup partial) / 4 / 5.

**`mask scan <pkg>`** — triage tĩnh. `data`:

```json
{ "apk":{"sha256":"...","size":56802345,
         "splits":["base.apk","split_config.arm64_v8a.apk","split_config.xxhdpi.apk"]},  // pm path → merge mọi split
  "manifest":{"debuggable":false,"cleartext":true,"exported":[...],"permissions":[...],
    "network_security_config":{                 // parse res/xml NSC nếu android:networkSecurityConfig có
      "present":true,
      "cleartext_per_domain":{"cdn.acme.io":true},
      "trust_user_anchors":false,               // <trust-anchors> có user store? (ảnh hưởng cert cài)
      "pin_sets":[{"domain":"api.acme.com","pins":["sha256/..."]}]}},
  "endpoints":["api.acme.com","auth.acme.com","cdn.acme.io"],   // từ manifest + code + NSC pin-set
  "framework":{"kind":"java","coverage":"supported"},   // java(supported) | cronet/flutter/rn(partial|unsupported) | unity/xamarin(unsupported v0.1)
  "native_libs":["libokhttp.so?","libflutter.so","libcronet.so"],  // dò trong split ABI (phải merge splits trước — xem apk.splits)
  "hardening":{"rasp":null,"play_integrity":"called"},
  "findings":[/* static findings */] }
```

`endpoints` là input host-scope cho tls-probe (lấy từ cả `network_security_config.pin_sets`). **Phải `pm path <pkg>` rồi merge mọi split** trước khi dò `native_libs`/`framework` — native lib nằm trong `split_config.<abi>.apk`, pull mỗi `base.apk` sẽ trượt detect Flutter/Cronet. NSC (`MASTG-TEST-0242`) là tín hiệu tĩnh pinning/cleartext/trust-anchor chính. Exit 0 / 6 (framework chưa hỗ trợ — vẫn trả data, nhãn rõ).

**`mask run <pkg> --profile default-dynamic`** — mode engine stack. Events: `action.started`, `mode.try/result` (ladder), `error+hint`, `finding`, `approval.requested`, `action.done`. `data`:

```json
{ "profile":"default-dynamic",
  "modules":[{"module":"ssl-unpin","mode_used":"zygisk-trustmgr","rung":2,"verify":{/* tls-probe output */}},
             {"module":"root-hide","mode_used":"zygisk-denylist"}],
  "flows":{"count":42,"decrypted":37,"hosts":["api.acme.com","auth.acme.com"],"evidence":"evidence/r7.pcap"},  // metadata flow (event `flow`, fence); body ở `sample`
  "findings":[...] }
```

Exit 0 / 5 (verify `unknown`/hết rung) / 6 (hardened).

**`mask mode ssl-unpin <pkg> --mode auto|<id>`** — 1 module. `--mode auto` leo thang; `--mode <id>` ép rung (bỏ qua ladder). `data`: `{module, mode_used, rung, verify}`. Events + exit như `run`.

**`mask report <pkg> --format md|json|html`** — Mục 8. `data` (với `--json`): report object. `--format md|html` ghi file, `data`:`{path}`. Exit 0.

**`mask teardown [--revert-cert] [--revert-proxy]`** — detach + kill frida-server + gỡ. Events: `step`, `approval.requested` nếu gỡ cert (device-wide). `data`:`{reverted:["cert","proxy"], frida_killed:true, clean:true}`; `clean` chỉ `true` khi **cả** thiết bị lẫn `project.yaml` đều thành công — nếu revert trên thiết bị xong nhưng ghi `project.yaml` lỗi (disk đầy, quyền...), `clean:false`, có thêm `persist_error` trong `data` và warning `teardown.persist_failed` (không phải `error` — thiết bị đã thực sự được gỡ), exit 5. Cùng cơ chế áp cho `mask setup`'s `persist_error`/warning `setup.persist_failed`. Exit 0 / 4 / 5.

## 10. Safety invariants, versioning & thứ tự implement

**Bốn invariant phải có test (không phải quy ước):**

1. **argv single-path:** `--plan` in đúng argv sẽ exec. Test: so sánh byte chuỗi plan với argv bắt ở executor (fake device).
2. **Untrusted fence:** nội dung từ đích chỉ đi trong `sample{origin:"target",trust:"untrusted"}` (Mục 2). Test: không chuỗi target nào xuất hiện trong `error.hint`, `agent.intent`, hay kênh lệnh.
3. **No-auto-follow:** không code path nào lấy URL/chuỗi từ dữ liệu đích rồi fetch/exec. Test: fuzz traffic body chứa URL + chuỗi lệnh → không request ngoài, không exec.
4. **Gate default-deny:** capability lạ → deny; `device.wide.*` luôn gated. Test: action với capability không khai → `ErrDenied`.

**frida-server self-security (invariant vận hành):** bind `127.0.0.1` + adb-forward, random port, teardown khi xong/abort. Không để mở 27042 ra mạng.

**Versioning:** `schema_version` riêng cho (a) envelope, (b) event `v`, (c) `module.yaml`, (d) `project.yaml`. Breaking change → tăng major. CLI `--json` schema là hợp đồng — không đổi field im lặng.

**Thứ tự implement (khớp W1–W8 của kế hoạch):**

| Tuần | Code theo mục spec |
| --- | --- |
| W1 | Mục 1 (envelope, exit, --plan), Mục 2 (event bus + single-writer), Mục 3 (scope), Mục 6 (gate interface) |
| W2 | Mục 4 (DeviceCapability + probe), binmgr (Mục 9: devices) |
| W3 | Mục 9: setup + teardown; Mục 6 gate áp cho cert/proxy |
| W4 | Mục 9: scan (+ framework/RASP detect, endpoints) |
| W5 | Mục 5 (manifest + ladder), Mục 9: run/mode |
| W6 | Mục 7 (tls-probe) — cốt tử |
| W7 | Mục 10 (fencing, no-auto-follow), Mục 8 (finding + report) |
| W8 | TUI (bố cục redesign trong kế hoạch) nối event bus + approval queue |

**Defaults đã khoá** (từ kế hoạch): rt/atz standalone tích hợp sau; v0.1 chỉ Java/OkHttp; emulator x86\_64 trước (máy thật follow-on); scope self-attest + warning (gate + fencing vẫn cứng từ v0.1; allowlist cưỡng chế = điều kiện gate của v1.x trước khi bật agent).

## 11. `mask serve` + MCP tool list (v1.x agent-driving)

Điều kiện bắt buộc trước khi phần này được dùng thật: `project.yaml`'s `scope.mode: enforced` (Mục 3) — tức allowlist **cưỡng chế**, không chỉ self-attest. `Gate.Execute` kiểm scope cho **mọi** hành động (gated lẫn không gated) trước khi phân loại capability; ở `enforced` + ngoài scope, nó từ chối thẳng (`ErrDenied`, event `scope.violation{enforced:true}`) mà không tạo action.

### 11.1 `mask serve` — daemon dài hạn, 1 project

```
mask serve --project <name>
```

Giữ sống **một** `Bus`/`Gate` cho suốt vòng đời process (khác mọi lệnh CLI khác, dựng Core riêng cho từng lần gọi rồi thoát) — đây là cái cả MCP server lẫn TUI Approvals view (Mục 11.4, chưa code) cùng nói chuyện. Tối đa **một** `mask serve` chạy mỗi project:

- `serve.lock` (PID file, tách biệt với `.lock` ngắn hạn của `project.yaml`'s mỗi lần `Save`) giữ suốt vòng đời; instance thứ hai trên cùng project bị từ chối ngay khi khởi động. Lock cũ của process đã chết (crash, không qua `defer Release()`) được tự nhận lại (kiểm PID còn sống hay không).
- Cùng `serve.lock` này còn chặn race "con người chạy CLI một lần trong khi daemon đang phục vụ cùng project" (Mục 4, named risk): `mask setup`/`run`/`mode`/`teardown` (`cmd/mask/resolve.go`'s `requireNoLiveDaemon`) thử giữ `serve.lock` suốt lệnh *trước khi* dựng `Gate` riêng của chúng — nếu `mask serve` đang chạy (đang giữ lock), lệnh một lần bị từ chối thẳng (`<cmd>.daemon_running`, `ExitGeneral`) thay vì âm thầm dựng một `Gate` thứ hai có thể chạy trùng cùng một capability phá hoại. `scan`/`doctor`/`devices`/`report`/`project` không gọi `Gate.Execute` nên không bị chặn — chỉ 4 lệnh thật sự gated mới cần.
- Trong cùng 1 daemon, nhiều gated action vẫn chạy đồng thời được (một từ agent qua MCP, một từ người qua TUI Approvals, hoặc agent gọi 2 tool liên tiếp trước khi cái đầu được duyệt) — `Gate.Execute` tự cấp `approval_id` qua mutex riêng (`gate.go`'s `idMu`) nên không còn 2 action trùng id (test: `internal/core/gate_test.go`'s `TestGateExecuteConcurrentAssignsUniqueApprovalIDs`, `go test -race`). `ProjectConfig.LastSetup` (cert/proxy đã cài, Mục 9's `setup`/`teardown`) cũng được đọc/ghi qua `SetLastSetup`/`LastSetupSnapshot`/`SaveLocked` (mutex riêng trong `ProjectConfig`) thay vì gán field trực tiếp, vì cùng lý do — test: `internal/core/project_test.go`'s `TestProjectConfigConcurrentSetLastSetupIsRaceFree`.
- In ra 1 dòng khởi động: địa chỉ MCP + token (Mục 11.2), rồi chờ `Ctrl+C`/`SIGTERM`.
- Người duyệt approval: mặc định, terminal của chính `mask serve` — một goroutine subscribe `Bus`, in request (`actor`, `title`, `target`, `capabilities`, `argv`) và đọc `y/N` từ stdin, dùng lại đúng quy ước `cliApprover` của CLI. Với `mask serve --tui`, thay bằng tab **Approvals** của TUI (Mục 11.4) — cùng một `Daemon.Resolve`/`Approver` phía sau, chỉ khác bề mặt UI; không dùng được cả hai cùng lúc (một goroutine đọc stdin, một bubbletea chiếm màn hình).
- Approval không có người duyệt trong `DefaultApprovalTimeout` (15 phút) → tự động `timeout` (deny), giống Mục 6 bước 4 ("timeout → deny"), chỉ khác thời lượng (CLI y/N chờ vô hạn trên tty thật; agent không share terminal nên cần cửa sổ dài hơn).

### 11.2 Transport: loopback + bearer token

`mask serve` tự mở một HTTP endpoint MCP (streamable-HTTP) — **không phải** điều khiển từ máy khác qua mạng, chỉ agent cùng máy khác process (CLAUDE.md's quyết định v1.x). Tự security như frida-server (Mục 10):

- bind `127.0.0.1` + port ngẫu nhiên (không cấu hình được) — không bao giờ mở ra mạng.
- token ngẫu nhiên 32 byte (hex, 64 ký tự), sinh mới mỗi lần `mask serve` khởi động, in ra đúng 1 lần ở dòng khởi động. Mọi request thiếu header `Authorization: Bearer <token>` hoặc sai token bị từ chối `401` ở lớp HTTP — trước khi chạm tới MCP.
- Không TLS (không cần cho loopback cùng máy); không có cơ chế auth nào khác ngoài token này.

```
mcp: http://127.0.0.1:52847/  (header: Authorization: Bearer 7a9c...e21f)
```

### 11.3 Danh sách MCP tool (1 tool = 1 lệnh CLI, Mục 9)

Mọi tool chạy trên **project của chính `mask serve` đang phục vụ** (`d.Project`), KHÔNG nhận `--project`/`--device` như CLI — ngoại lệ duy nhất là `mask_init`, tool tạo project **mới**, độc lập với project `mask serve` đang chạy. Actor của mọi hành động agent gọi qua MCP là `"agent"` (Mục 2/6), không phải `"human"`.

| tool | ↔ lệnh CLI | args chính | gated? |
| --- | --- | --- | --- |
| `mask_init` | `mask init` | `name, package, device` | không |
| `mask_doctor` | `mask doctor` | *(không có)* | không |
| `mask_devices` | `mask devices` | `device?` | không |
| `mask_scan` | `mask scan` | `package` | không (nhưng vẫn qua gate để kiểm scope, Mục 3) |
| `mask_setup` | `mask setup` | `ca_cert_path, proxy_addr?, frida_version?, frida_server_bin?, frida_port?` | **có** (cert/proxy) |
| `mask_mode` | `mask mode` | `module, package, mode?, frida_bin?, modules_dir?, flow_log?, target_hosts?, window_sec?` | tùy capability của mode chọn |
| `mask_run` | `mask run` | `package, profile?, mode?, frida_bin?, modules_dir?, flow_log?, target_hosts?, window_sec?` | tùy capability từng module |
| `mask_report` | `mask report` | `package, format?` | không |
| `mask_teardown` | `mask teardown` | `revert_cert?, revert_proxy?` | **có**, nếu revert cert/proxy đã cài |
| `mask_check_approval` | *(không có — chỉ MCP)* | `approval_id` | không |

Mọi field `?` có default giống flag CLI tương ứng (`mode: "auto"`, `frida_bin: "frida"`, `modules_dir: "modules"`, `window_sec: 20`, `profile: "default-dynamic"`, `format: "md"`) khi agent bỏ qua, vì MCP arg không đi qua cobra nên không tự có default.

**Kết quả của tool không gated:** đúng envelope của Mục 1 (`schema_version, command, run_id, ok, data, warnings, error`) — y hệt `--json` của lệnh CLI tương ứng.

**Kết quả của tool gated** (`mask_setup`, `mask_mode`, `mask_run`, `mask_teardown`) — một trong hai dạng, tool KHÔNG BAO GIỜ block chờ người duyệt (Mục 6's "Agent qua MCP"):

```json
// còn đang chờ duyệt — approval_id dùng để poll mask_check_approval
{ "status": "pending_approval", "approval_id": "ap3" }
// đã có kết quả (chạy xong, bị deny, hoặc lỗi) — envelope y hệt Mục 1
{ "status": "ok", "envelope": { "schema_version":"0.1", "command":"setup", "ok":true, "data":{...} } }
```

**`mask_check_approval { approval_id }`** → `{ "status": "pending" | "allow" | "deny" | "timeout" | "unknown" }`. `"unknown"` nghĩa là daemon này chưa từng thấy `approval_id` đó (sai id, hoặc hỏi nhầm daemon khác).

**Giới hạn biết trước, không phải bug (`shortcut` trong code — `Daemon.SubmitFunc`'s doc comment):** một lệnh nhiều bước gated liên tiếp (vd `mask setup` với cả cert *và* proxy đều cần duyệt) chỉ lộ `approval_id` của bước gated **đầu tiên** cho mỗi lần gọi tool. Nếu bước đó được duyệt/từ chối xong mà lệnh còn bước gated tiếp theo, agent hiện chưa có cách biết — gọi lại tool sẽ **chạy lại từ đầu** (làm lại các bước đã xong). Chấp nhận được với số bước gated hiện tại (setup: tối đa 2, nối tiếp nhau); nâng cấp (làm `fn` resumable theo từng bước) trước khi thêm lệnh có >2 bước gated nối tiếp vào danh sách này.

### 11.4 TUI Approvals view

```
mask serve --project <name> --tui
```

Thay vì prompt `y/N` trên terminal của `mask serve`, mở TUI (`internal/tui`) với tab thứ 4 "Approvals" bên cạnh Log/Findings/Traffic — cần TTY thật (`isatty`, giống `mask tui`). TUI nối trực tiếp vào `Daemon` đang sống (`d.Bus.Subscribe()` + `d.Resolve`), không qua file hay subprocess:

- Mỗi `approval.requested` daemon này thấy được thêm vào danh sách; chọn 1 cái (↑/↓), `y` duyệt / `n` từ chối — gọi thẳng `Daemon.Resolve`. Không có phím "duyệt tất cả" (Mục 6.5: lớp phá hoại luôn duyệt từng cái). Mục bị gỡ khỏi danh sách khi `approval.resolved` quay lại qua `Bus` (duyệt/từ chối từ chính TUI, hoặc timeout 15 phút Mục 11.1) — không gỡ lạc quan ngay khi bấm phím, để không lệch với quyết định thật của Gate nếu trùng thời điểm hết hạn.
- **Giới hạn kiến trúc hiện tại (không phải bug của Approvals view):** danh sách này chỉ hiện request có `actor: "agent"` — vì đường duy nhất nộp hành động vào `Gate` của **daemon đang chạy** là MCP tool call (Mục 11.3 hardcode `core.ActorAgent`). Một lệnh CLI một lần chạy riêng (`mask teardown` ở terminal khác) dựng `Gate`/`Approver` của chính nó (prompt `y/N` trên terminal đó), hoàn toàn tách biệt — không bao giờ hiện ở tab này, dù cùng project; nay thêm nữa, `setup`/`run`/`mode`/`teardown` bị `requireNoLiveDaemon` (Mục 11.1) từ chối thẳng khi `mask serve` đang chạy, nên trong thực tế lệnh đó còn không chạy được để mà hiện. Sẽ hiện `actor: "human"` ở đây nếu sau này có thêm đường CLI nộp thẳng vào daemon (vd `mask submit`) — không cần sửa `internal/tui` hay `internal/core`.
- Khi `--tui`, panel Actions (sidebar bên phải, `mask tui` độc lập) vẫn bị ẩn — thêm một lớp nữa, không phải lớp duy nhất: dù panel có hiện, mọi subprocess nó spawn (`mask setup`/`teardown`...) đi qua cùng `requireNoLiveDaemon` như CLI thật, nên vẫn bị từ chối khi daemon đang giữ `serve.lock`. Race "concurrent human-CLI + agent-MCP... không double-run" (Mục 4) nay có test thật (`cmd/mask/daemon_lock_test.go`), không còn là named risk chưa kiểm.
