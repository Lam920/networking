# Tài liệu kỹ thuật — mini-conntrack

> Tài liệu này giải thích **cách implement** của dự án.  
> Spec gốc (yêu cầu thiết kế) nằm trong `README.md`.

---

## Mục lục

1. [Tổng quan kiến trúc](#1-tổng-quan-kiến-trúc)
2. [Module capture](#2-module-capture)
3. [Module parse](#3-module-parse)
4. [Module tuple](#4-module-tuple)
5. [Module conntrack — cốt lõi](#5-module-conntrack--cốt-lõi)
6. [Module proto\_tcp — TCP state machine](#6-module-proto_tcp--tcp-state-machine)
7. [Module proto\_icmp](#7-module-proto_icmp)
8. [Module proto\_udp](#8-module-proto_udp)
9. [Module output](#9-module-output)
10. [Module main — vòng lặp chính](#10-module-main--vòng-lặp-chính)
11. [Hệ thống test](#11-hệ-thống-test)
12. [Build và chạy](#12-build-và-chạy)
13. [Quyết định thiết kế nhỏ](#13-quyết-định-thiết-kế-nhỏ)

---

## 1. Tổng quan kiến trúc

```
AF_PACKET socket
      │
      ▼
  capture.c          ← mở socket, nhận raw frame
      │
      ▼
  parse.c            ← Ethernet → IPv4 → TCP/UDP/ICMP, ra pkt_info
      │
      ▼
  conntrack.c        ← lookup / create / destroy connection
      │
      ├── proto_tcp.c   ← TCP state machine + timeout
      ├── proto_icmp.c  ← ICMP timeout refresh
      └── proto_udp.c   ← UDP timeout refresh
      │
      ▼
  output.c           ← [NEW] / [UPDATE] / [DESTROY] / dump
```

Toàn bộ chạy trong **một thread**, một vòng lặp `poll()`. Không có mutex, không có atomic.  
Tất cả trạng thái nằm trong:
- `g_stats` — bộ đếm toàn cục (khai báo trong `stats.h`, định nghĩa trong `stats.c`)
- `ct_table` — hash table (con trỏ uthash, `static` trong `conntrack.c`)
- `conn_pool` — mảng struct conn cấp phát một lần lúc khởi động

---

## 2. Module capture

**File:** `src/capture.h`, `src/capture.c`

### Cách hoạt động

1. `if_nametoindex()` lấy ifindex từ tên interface.
2. `socket(AF_PACKET, SOCK_RAW, protocol=0)` tạo socket với `protocol=0` để **không** kích hoạt hook nhận gói ngay khi tạo. Nếu dùng `ETH_P_IP` ở đây, kernel sẽ đăng ký hook ngay lập tức cho *mọi* interface.
3. `bind()` với `sll_protocol = htons(ETH_P_ALL)` và `sll_ifindex = ifindex`. **Phải dùng `ETH_P_ALL`**: gói đi ra (`PACKET_OUTGOING`) chỉ được sao chép cho socket đăng ký `ETH_P_ALL`.
4. `fcntl(O_NONBLOCK)` để vòng lặp `poll()` có thể hoạt động non-blocking.
5. `capture_recv()` gọi `recvfrom(..., MSG_TRUNC, ...)`:
   - `MSG_TRUNC` trả về **độ dài thật** của gói dù buffer nhỏ hơn.
   - Caller đọc được `min(n, sizeof(buf))` byte thực.

### Lọc gói

Sau `recvfrom`, kiểm tra `sll.sll_ifindex != g_ifindex` để chống stray packet (phòng thủ thêm).  
Lọc `pkttype` được thực hiện ở **main.c** (không ở capture.c) vì đây là quyết định policy:
- Giữ: `PACKET_HOST`, `PACKET_OUTGOING`
- Bỏ + đếm `other`: `PACKET_BROADCAST`, `PACKET_MULTICAST`, `PACKET_OTHERHOST`

---

## 3. Module parse

**File:** `src/parse.h`, `src/parse.c`

### Nguyên tắc

> **Mọi phép đọc đều kiểm tra biên.** Không bao giờ ép kiểu con trỏ buffer thành struct header.

Tất cả đọc qua `memcpy` + `ntohs`/`ntohl`. Parse lỗi → tăng counter, return sớm, không crash.

### Luồng parse

```
buf[0..len-1]
  │
  ├── Ethernet (cần ≥14 byte)
  │     offset=12 → ethertype
  │     nếu 0x8100: skip 4 byte VLAN, đọc ethertype tiếp
  │     nếu ≠0x0800: PARSE_OTHER
  │
  ├── IPv4 (l3_start = offset sau ethertype)
  │     version==4, ihl>=5, l3_start+ihl*4 ≤ len
  │     tot_len: nếu ==0 thì dùng len-l3_start (GSO), sinon check bounds
  │     fragment check: MF bit | frag_offset ≠ 0 → PARSE_FRAGMENT
  │     proto phải là TCP(6), UDP(17), hoặc ICMP(1)
  │
  └── L4 (l4_start = l3_start + ihl*4)
        l4_avail = min(len, l3_start+l3_len) - l4_start
        TCP: ≥20 byte, doff≥5, doff*4≤l4_avail
        UDP: ≥8 byte
        ICMP: ≥8 byte, type phải là 8 hoặc 0
```

### l3_len vs bytes đọc được

`l3_len` = độ dài gói IP theo `tot_len` (dùng cho bộ đếm bytes).  
`l4_avail` = số byte thực sự có trong buffer để parse L4 — bị giới hạn bởi cả `tot_len` lẫn `len`.  
Hai giá trị này có thể khác nhau khi có Ethernet padding.

### Kết quả trả về

```c
typedef enum {
    PARSE_OK,       // parse thành công, pkt_info được điền
    PARSE_OTHER,    // non-IPv4, non-TCP/UDP/ICMP, ICMP type lạ
    PARSE_MALFORMED,// header không hợp lệ
    PARSE_FRAGMENT, // gói bị phân mảnh
} parse_result_t;
```

---

## 4. Module tuple

**File:** `src/tuple.h`, `src/tuple.c`

### Struct tuple (16 byte — key hash table)

```
 0       4       8       12  13  14  15  16
 ┌───────┬───────┬───────────┬───┬────────┐
 │src_ip │dst_ip │  union(4) │pro│ pad[3] │
 └───────┴───────┴───────────┴───┴────────┘
```

Union (4 byte):
- `tcp` / `udp`: `sport(2) + dport(2)` — cùng layout, dùng chung
- `icmp`: `id(2) + type(1) + code(1)`

**QUAN TRỌNG:** Phải `memset(&t, 0, sizeof(t))` trước khi điền. Hash table so sánh theo từng byte — rác trong `pad` hoặc phần union không dùng sẽ gây lookup sai.

### tuple_invert

| Proto | Phép đảo |
|---|---|
| TCP / UDP | swap src_ip↔dst_ip, swap sport↔dport |
| ICMP | swap src_ip↔dst_ip, giữ id, đổi type (8↔0) |

Tính chất: `invert(invert(t)) == t` (được xác nhận bằng unit test).

---

## 5. Module conntrack — cốt lõi

**File:** `src/conntrack.h`, `src/conntrack.c`

### Pool

```
conn_pool[max_conn]  (calloc một lần, giải phóng khi thoát)
      │
      ├── free_list → c[0] → c[1] → ... (singly linked via next_free)
      │
      └── ct_table (uthash)
            ├── c[0].th[0]  (orig)
            ├── c[0].th[1]  (reply)
            ├── c[1].th[0]
            └── ...
```

Mỗi connection chiếm **hai** entry trong `ct_table` (th[0] = orig, th[1] = reply).  
Một lần HASH_FIND trả về tuple_hash → biết ngay connection và chiều.

### ct_process_packet — logic chính

```
1. tuple_from_pkt(pi) → key
2. HASH_FIND(key) → th
3. Bỏ qua nếu th→ct→status & DYING (phòng thủ)
4. Nếu th và timeout_at ≤ now: lazy expiry → conn_destroy(c, "timeout")
5. Nếu th còn tồn tại:
   a. TCP reopen check: SYN trên TIME_WAIT/CLOSE → destroy + tạo mới
   b. SEEN_REPLY nếu dir==REPLY (đặt TRƯỚC khi gọi proto_update)
   c. gọi tcp/icmp/udp_update tương ứng
   d. tăng bộ đếm
   e. nếu state_changed → emit [UPDATE]
6. Nếu không có th (hoặc vừa destroy):
   a. proto_may_create(pi) → false: stats.invalid++
   b. pool_alloc() → NULL: stats.table_full++
   c. Điền th[0], th[1]; check SELF
   d. HASH_ADD cả hai entry (hoặc chỉ th[0] nếu SELF)
   e. proto_init; count orig packet; emit [NEW]
```

### SEEN_REPLY trước proto_update

Việc đặt `SEEN_REPLY` trước khi gọi `udp_update` là có chủ đích: `udp_update` kiểm tra bit này để chọn timeout dài hơn. Nếu đặt sau, reply packet đầu tiên sẽ nhận timeout ngắn.

### GC (Garbage Collection)

GC chạy mỗi ~1 giây từ main loop.  
**Vấn đề:** uthash cho phép xóa entry *hiện tại* trong `HASH_ITER`, nhưng xóa entry khác (th[1] trong khi đang iterate th[0]) là không an toàn.

**Giải pháp:** Thu thập con trỏ connection hết hạn vào mảng tạm, đánh dấu `CT_S_DYING`, rồi hủy sau khi vòng lặp xong.

Chỉ xử lý entry với `dir == CT_DIR_ORIG` để tránh đếm mỗi connection hai lần.

### Status bits

| Bit | Khi nào bật |
|---|---|
| `CT_S_SEEN_REPLY` | Gói đầu tiên từ chiều reply |
| `CT_S_ASSURED` | TCP vào ESTABLISHED |
| `CT_S_DYING` | Đang trong quá trình GC (tạm thời) |
| `CT_S_SELF` | Gói loopback: orig_tuple == reply_tuple |

---

## 6. Module proto\_tcp — TCP state machine

**File:** `src/proto_tcp.h`, `src/proto_tcp.c`

### Flag classifier

Thứ tự ưu tiên (lấy lớp đầu tiên khớp):

```
RST bật → F_RST   (ưu tiên cao nhất: RST+SYN vẫn là RST)
SYN+ACK → F_SYNACK
SYN      → F_SYN
FIN      → F_FIN
ACK      → F_ACK
còn lại  → F_NONE
```

### State machine

Implement bằng switch lồng theo `(state, flag_class, dir)`.  
Không dùng if/else nhiều tầng để dễ đối chiếu với bảng trong README.

Các transition đặc biệt:
- `SYN_RECV + orig + ACK` → bật `CT_S_ASSURED`
- `SYN_RECV + orig + FIN` → bật `CT_S_ASSURED` + lưu `tcp_fin_dir`
- `FIN_WAIT + ≠fin_dir + FIN` → phụ thuộc giá trị runtime `tcp_fin_dir`
- `LAST_ACK + ==fin_dir + ACK` → phụ thuộc giá trị runtime `tcp_fin_dir`

Hai trường hợp cuối không thể encode thuần túy trong bảng tĩnh nên dùng runtime check.

### Unexpected transitions

Khi gói không khớp bất kỳ row nào trong bảng (ví dụ: SYN chiều reply ở SYN_SENT = simultaneous open), state giữ nguyên và `g_stats.tcp_unexpected++`.

### Timeout

```c
SYN_SENT:    120 s
SYN_RECV:     60 s
ESTABLISHED: 432000 s (5 ngày, có thể override bằng -e)
FIN_WAIT:    120 s
LAST_ACK:     30 s
TIME_WAIT:   120 s
CLOSE:        10 s
```

Timeout được refresh sau **mỗi** packet, dùng timeout của **state mới** (không phải state cũ).

---

## 7. Module proto\_icmp

**File:** `src/proto_icmp.h`, `src/proto_icmp.c`

Đơn giản nhất: không có state machine.

- `icmp_init`: đặt `timeout_at = now + 30s`
- `icmp_update`: refresh `timeout_at = now + 30s`
- Không bao giờ bật `CT_S_ASSURED`
- Hai ping song song dùng `id` khác nhau → hai connection riêng (nhờ `id` trong tuple)

---

## 8. Module proto\_udp

**File:** `src/proto_udp.h`, `src/proto_udp.c`

Không có state machine, nhưng có hai mức timeout:

| Điều kiện | Timeout |
|---|---|
| Chưa thấy reply (`!CT_S_SEEN_REPLY`) | 30 s |
| Đã thấy reply (`CT_S_SEEN_REPLY`) | 180 s |

`udp_update` kiểm tra `c->status & CT_S_SEEN_REPLY`. Bit này được caller (conntrack.c) đặt **trước** khi gọi `udp_update`, nên reply packet đầu tiên đã nhận timeout 180 s.

Mọi gói UDP đều có thể tạo connection (`proto_may_create` trả về 1 với UDP).

---

## 9. Module output

**File:** `src/output.h`, `src/output.c`

### Format output

Bắt chước `conntrack -E` / `conntrack -L`:

```
[NEW]     tcp  6  120    SYN_SENT src=A dst=B sport=X dport=Y [UNREPLIED] src=B dst=A sport=Y dport=X
[UPDATE]  tcp  6  60     SYN_RECV src=A dst=B sport=X dport=Y src=B dst=A sport=Y dport=X
[UPDATE]  tcp  6  432000 ESTABLISHED src=... src=... [ASSURED]
[DESTROY] tcp  6  10     CLOSE src=... packets=N bytes=N src=... packets=N bytes=N [ASSURED] reason=timeout
```

**Giữa hai tuple:**
- `[UNREPLIED]` nếu `!(status & CT_S_SEEN_REPLY)`

**Cuối dòng:**
- `[ASSURED]` nếu `status & CT_S_ASSURED`
- `reason=X` chỉ trong `[DESTROY]`

**Cột thứ ba** (ví dụ `432000`) là số giây còn lại đến timeout, tính từ `now`.

### Quiet mode

`output_set_quiet(1)` tắt in event (`[NEW]`, `[UPDATE]`, `[DESTROY]`).  
`output_dump_conn()` **luôn** in bất kể quiet mode (dùng cho SIGUSR1 dump).

---

## 10. Module main — vòng lặp chính

**File:** `src/main.c`

### Tham số CLI

| Flag | Mặc định | Mô tả |
|---|---|---|
| `-i, --iface` | (bắt buộc) | Interface |
| `-m, --max-conn` | 4096 | Pool size |
| `-e, --est-timeout` | 432000 | TCP EST timeout (giây) |
| `-q, --quiet` | tắt | Không in event |
| `-h, --help` | | Help |

### Signal handling

Signal handler **chỉ đặt flag** (`volatile sig_atomic_t`), không gọi printf hay bất kỳ hàm không re-entrant nào.

| Signal | Hành động |
|---|---|
| `SIGINT` / `SIGTERM` | `g_quit = 1` → thoát vòng lặp |
| `SIGUSR1` | `g_dump = 1` → dump bảng ngay đầu iteration tiếp |

### Vòng lặp poll()

```
while (!g_quit):
  1. Kiểm tra g_dump → dump nếu cần
  2. Tính poll timeout để GC chạy đúng mỗi 1000ms
  3. poll(fd, timeout)
     - EINTR → loop tiếp (signal vừa đến)
  4. Nếu POLLIN:
     - Đọc tối đa 256 gói (giới hạn để GC không bị starved)
     - Mỗi gói: filter pkttype → parse → ct_process_packet
  5. Nếu đủ 1000ms từ lần GC cuối → ct_gc(now)

Shutdown:
  - Dump bảng lần cuối
  - output_stats
  - capture_print_stats (PACKET_STATISTICS từ kernel)
  - ct_cleanup → free pool
```

### Đếm gói

`packets_seen` tăng **mọi** gói qua bộ lọc ifindex, bao gồm cả broadcast/multicast (những gói này cũng được đếm vào `other`).

---

## 11. Hệ thống test

**Thư mục:** `tests/`

### Chạy test

```bash
make test          # build + chạy với ASan + UBSan
```

Không cần root, không cần mạng. Mỗi test binary tự exit 0 (pass) hoặc 1 (fail).

### test\_parse.c — 19 test cases

| TC | Mô tả | Kỳ vọng |
|---|---|---|
| TC01 | TCP hợp lệ | PARSE_OK, kiểm tra src/dst/port/flags |
| TC02 | ICMP echo request hợp lệ | PARSE_OK, type=8, id đúng |
| TC03 | UDP hợp lệ | PARSE_OK, sport/dport đúng |
| TC04 | VLAN tag 802.1Q | PARSE_OK (parser bỏ qua 4 byte VLAN) |
| TC05 | EtherType ARP (0x0806) | PARSE_OTHER |
| TC06 | IPv4 ihl=4 (< 5) | PARSE_MALFORMED |
| TC07 | IPv4 tot_len vượt buffer | PARSE_MALFORMED |
| TC08 | Ethernet padding (frame > IP packet) | PARSE_OK, l3_len từ tot_len |
| TC09 | IPv4 fragment MF=1 | PARSE_FRAGMENT |
| TC10 | IPv4 fragment offset≠0 | PARSE_FRAGMENT |
| TC11 | TCP doff=4 (< 5) | PARSE_MALFORMED |
| TC12 | TCP doff×4 > l4_avail | PARSE_MALFORMED |
| TC13 | Frame < 14 byte | PARSE_MALFORMED |
| TC14 | Frame không đủ IPv4 header | PARSE_MALFORMED |
| TC15 | Frame bị cắt ở L4 | PARSE_MALFORMED |
| TC16 | ICMP type=3 (Dest. Unreachable) | PARSE_OTHER |
| TC17 | ICMP echo reply (type=0) | PARSE_OK |
| TC18 | Protocol OSPF (89) | PARSE_OTHER |
| TC19 | l3_len lấy từ tot_len (không phải len) | l3_len == 40 |

### test\_tuple.c — 12 test cases

| TC | Mô tả | Kỳ vọng |
|---|---|---|
| TC01 | tuple_from_pkt cho TCP | Trường đúng, pad=0 |
| TC02 | tuple_from_pkt cho ICMP | id, type đúng; code=0 |
| TC03 | tuple_from_pkt cho UDP | sport/dport đúng |
| TC04 | invert idempotent — TCP | invert(invert(t)) == t |
| TC05 | invert idempotent — ICMP | invert(invert(t)) == t |
| TC06 | invert idempotent — UDP | invert(invert(t)) == t |
| TC07 | invert TCP đảo đúng | src↔dst, sport↔dport |
| TC08 | ICMP type swap 8↔0 | type=8→0, type=0→8 |
| TC09 | Self-tuple TCP (127.0.0.1:8080→127.0.0.1:8080) | tuple == invert(tuple) |
| TC10 | ICMP không phải self-tuple | type 8↔0 → không bằng nhau |
| TC11 | Padding luôn 0 sau from_pkt | Dù buf ban đầu đầy 0xAB |
| TC12 | tuple_eq đúng | Same tuple → eq; diff dst → neq |

### test\_tcp\_sm.c — 20 test cases

| TC | Mô tả | Kỳ vọng |
|---|---|---|
| TC01 | SYN_SENT + orig SYN | Không đổi state (retx) |
| TC02 | SYN_SENT + reply SYNACK | → SYN_RECV |
| TC03 | SYN_SENT + RST | → CLOSE |
| TC04 | SYN_RECV + reply SYNACK | Không đổi (retx) |
| TC05 | SYN_RECV + orig ACK | → ESTABLISHED, ASSURED bật |
| TC06 | SYN_RECV + orig FIN | → FIN_WAIT, ASSURED, fin_dir=ORIG |
| TC07 | SYN_RECV + RST | → CLOSE |
| TC08 | ESTABLISHED + FIN (orig) | → FIN_WAIT, fin_dir=ORIG |
| TC09 | ESTABLISHED + FIN (reply) | → FIN_WAIT, fin_dir=REPLY |
| TC10 | ESTABLISHED + RST | → CLOSE |
| TC11 | FIN_WAIT + ≠fin_dir + FIN | → LAST_ACK |
| TC12 | FIN_WAIT + RST | → CLOSE |
| TC13 | LAST_ACK + ==fin_dir + ACK | → TIME_WAIT |
| TC14 | LAST_ACK + RST | → CLOSE |
| TC15 | TIME_WAIT + ACK | Giữ nguyên |
| TC16 | Luồng handshake đầy đủ | SYN→…→TIME_WAIT |
| TC17 | SYN → RST (port đóng) | → CLOSE, không ASSURED |
| TC18 | Reopen condition | SYN → TCP_F_SYN; TIME_WAIT+SYN tăng tcp_unexpected |
| TC19 | Timeout được refresh | timeout_at > fake_now sau mỗi packet |
| TC20 | Flag classifier | Mọi lớp flag đúng; RST+SYN → RST |

---

## 12. Build và chạy

### Build

```bash
make          # release: -O2
make debug    # debug: -O1 -g -fsanitize=address,undefined
make test     # unit tests (debug flags)
make clean
```

### Chạy

Cần `CAP_NET_RAW`:

```bash
# Cách 1: sudo
sudo ./mini-conntrack -i veth-h

# Cách 2: setcap (một lần sau mỗi lần build)
sudo setcap cap_net_raw+ep ./mini-conntrack
./mini-conntrack -i veth-h

# Debug với ASan:
make debug
sudo ./mini-conntrack-debug -i veth-h  # (hoặc make debug tạo ./mini-conntrack với flag debug)
```

### Dựng topology test

```bash
sudo ./topo1.sh up           # tạo veth-c / veth-h + nftables
sudo ./topo1.sh up nooffload # tắt TSO/GSO/GRO
sudo ./topo1.sh down
```

### Kịch bản kiểm tra cơ bản

```bash
# Terminal 1: chạy tracker
sudo ./mini-conntrack -i veth-h

# Terminal 2: so sánh với conntrack thật
sudo conntrack -E

# Ping test
ip netns exec ft-client ping -c 3 10.10.0.1

# TCP test  
# Terminal 3: nc -lk 5000
# Terminal 2: ip netns exec ft-client nc 10.10.0.1 5000

# Dump bảng
sudo kill -USR1 $(pidof mini-conntrack)

# Thoát và xem stats
Ctrl+C
```

---

## 13. Quyết định thiết kế nhỏ

*(Những điểm spec không nói rõ, đã tự quyết định.)*

| Vấn đề | Quyết định | Lý do |
|---|---|---|
| UDP scope | Implement UDP ngay (spec nói "để sau") | User request |
| uthash location | Dùng system `/usr/include/uthash.h` | Package `uthash-dev` đã có, không cần vendor |
| g_stats definition | Tách ra `stats.c` riêng | Test binaries link cùng file, tránh duplicate definition |
| proto_update không gọi emit | emit gọi từ conntrack.c sau khi nhận return value | Giữ proto_*.c độc lập, test được không cần output.c |
| `output_dump_conn` luôn in | Không check `g_quiet` | Spec: dump là explicit request, không bị quiet ảnh hưởng |
| `packets_seen` đếm cả other | Đếm trước khi lọc pkttype | Muốn biết tổng số gói kernel giao cho socket |
| Makefile quiet mode | `ifeq(MAKECMDGOALS,test)` | Tránh phức tạp target-specific variable với pattern rules |
| debug target | `make debug` clean rồi rebuild | Tránh link object debug và release lẫn lộn |
