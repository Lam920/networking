# mini-conntrack

Một flow tracker kiểu Linux conntrack, viết bằng C, chạy ở user space. Nó bắt gói trên một interface bằng `AF_PACKET`, ghép các gói thành connection hai chiều (tuple orig/reply), theo dõi trạng thái TCP và ICMP echo, rồi in sự kiện giống `conntrack -E`.

Mục tiêu của project là **học**: hiểu cách conntrack trong kernel tổ chức dữ liệu và trạng thái, luyện hash map, quản lý vòng đời đối tượng và xử lý gói an toàn. Tracker chỉ **quan sát** (đọc bản sao gói), không bao giờ chặn hay sửa gói.

> Ghi chú cho người/agent implement: tài liệu này là spec. Mọi quyết định thiết kế đã chốt nằm ở đây; chỗ nào spec không nói, chọn cách đơn giản nhất và ghi lại trong phần "Ghi chú implement" ở cuối file. Làm theo đúng thứ tự milestone ở mục 12, mỗi milestone phải build sạch và chạy được trước khi sang cái tiếp theo.

---

## 1. Phạm vi

**Trong phạm vi (MVP)**
- IPv4.
- TCP và ICMP echo (request/reply). UDP để sau.
- Connection hai chiều kiểu conntrack: mỗi connection có tuple orig và tuple reply, cả hai cùng nằm trong hash table.
- TCP state machine rút gọn, chế độ **strict** (chỉ SYN mới tạo connection).
- Một thread, một vòng lặp `poll()`.
- GC: quét toàn bảng mỗi giây + kiểm tra hết hạn lười lúc lookup.
- Output: event log (`[NEW]`, `[UPDATE]`, `[DESTROY]`), dump bảng khi nhận `SIGUSR1`, thống kê khi thoát (`SIGINT`/`SIGTERM`).

**Ngoài phạm vi (cố ý bỏ qua, không phải bug)**
- IPv6, VLAN tag do phần cứng bóc (`PACKET_AUXDATA`).
- NAT, expectation/helper, ICMP error gắn vào connection gốc (RELATED).
- TCP sequence/window tracking (hệ quả: một RST giả mạo đủ đóng entry).
- Ghép IP fragment.
- TCP simultaneous open.
- Chế độ loose, early drop, GC O(1) (xem mục 13).

---

## 2. Môi trường và topology test

Phát triển trên Ubuntu 24.04. Traffic được sinh trong một network namespace nối với host qua cặp veth:

```
[netns ft-client]  veth-c ======== veth-h  [host]
   10.10.0.2/24                    10.10.0.1/24
```

Dựng/xóa bằng script có sẵn:

```bash
sudo ./topo1.sh up            # tạo topology
sudo ./topo1.sh up nooffload  # tạo + tắt TSO/GSO/GRO
sudo ./topo1.sh down
```

Script còn tạo một bảng nftables nhỏ (`inet flowtest`) để kernel bật conntrack trong host namespace, nhờ đó `sudo conntrack -L` / `sudo conntrack -E` dùng được làm đáp án đối chiếu.

Gói cần cài:

```bash
sudo apt install build-essential gdb valgrind tcpdump conntrack iperf3 netcat-openbsd
```

---

## 3. Build và chạy

- C11, chỉ dùng libc + `uthash.h` (vendor tại `third_party/uthash.h`, không cài thêm thư viện nào khác).
- `make` build bản release: `-std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE`.
- `make debug` build bản debug: `-O1 -g -fsanitize=address,undefined`.
- `make test` build và chạy unit test (mục 11).

Chạy cần `CAP_NET_RAW`:

```bash
sudo ./mini-conntrack -i veth-h
# hoặc cấp capability một lần sau mỗi lần build:
sudo setcap cap_net_raw+ep ./mini-conntrack && ./mini-conntrack -i veth-h
```

Tham số dòng lệnh (`getopt_long`):

| Tham số | Mặc định | Ý nghĩa |
|---|---|---|
| `-i, --iface NAME` | bắt buộc | Interface để bắt gói |
| `-m, --max-conn N` | 4096 | Kích thước pool connection |
| `-e, --est-timeout SEC` | 432000 | Timeout của TCP ESTABLISHED (giảm xuống khi test) |
| `-q, --quiet` | tắt | Không in event, chỉ in dump và thống kê |
| `-h, --help` | | In hướng dẫn |

---

## 4. Cấu trúc mã nguồn

```
mini-conntrack/
├── Makefile
├── README.md
├── topo1.sh
├── third_party/uthash.h
├── src/
│   ├── main.c          # parse tham số, signal, vòng lặp poll, GC tick
│   ├── capture.c/.h    # mở socket AF_PACKET, nhận gói, PACKET_STATISTICS
│   ├── parse.c/.h      # Ethernet → IPv4 → TCP/ICMP, ra struct pkt_info
│   ├── tuple.c/.h      # struct tuple, invert, so sánh, in
│   ├── conntrack.c/.h  # pool, hash table, lookup/create/destroy, xử lý gói, GC
│   ├── proto_tcp.c/.h  # phân loại flag, bảng state machine, timeout TCP
│   ├── proto_icmp.c/.h # xử lý ICMP echo
│   ├── output.c/.h     # in event, dump bảng, in thống kê
│   └── stats.h         # bộ đếm toàn cục
└── tests/
    ├── test_parse.c
    ├── test_tuple.c
    └── test_tcp_sm.c
```

---

## 5. Capture

1. Lấy ifindex bằng `if_nametoindex()`; không có thì báo lỗi và thoát.
2. Tạo socket với **protocol = 0**: `socket(AF_PACKET, SOCK_RAW, 0)`. Với protocol khác 0, kernel đăng ký hook cho *mọi* interface ngay khi tạo socket, gói của interface khác sẽ lọt vào hàng đợi trước khi kịp `bind()`.
3. `bind()` với `sll_family = AF_PACKET`, `sll_protocol = htons(ETH_P_ALL)`, `sll_ifindex = ifindex`. Phải là `ETH_P_ALL`: gói **đi ra** chỉ được chép cho socket đăng ký `ETH_P_ALL`, dùng `ETH_P_IP` sẽ mất nửa flow. Quên đặt `sll_protocol` thì socket không nhận gì mà không báo lỗi.
4. Nhận bằng `recvfrom(fd, buf, sizeof buf, MSG_TRUNC, (struct sockaddr *)&sll, &len)`:
   - Buffer 65536 byte (gói GSO/GRO có thể lớn hơn MTU nhiều).
   - Giá trị trả về khi có `MSG_TRUNC` là **độ dài thật** của gói; số byte đọc được = `min(ret, sizeof buf)`. Parse chỉ trên phần đọc được.
5. Lọc theo `sockaddr_ll`:
   - `sll_ifindex != ifindex` → bỏ (phòng thủ thêm).
   - `sll_pkttype`: giữ `PACKET_HOST` và `PACKET_OUTGOING`; `PACKET_BROADCAST`/`PACKET_MULTICAST` → đếm `other`; `PACKET_OTHERHOST` → đếm `other`.
6. Socket để non-blocking; vòng lặp chính dùng `poll()`.
7. Khi thoát, đọc `getsockopt(SOL_PACKET, PACKET_STATISTICS)` và in `tp_packets` / `tp_drops`.

MVP chỉ chạy trên `veth-h` của topology 1. Không hỗ trợ `lo` (trên loopback mỗi gói xuất hiện hai lần, OUTGOING rồi HOST, logic lọc khác).

---

## 6. Parse

Nguyên tắc: **mọi phép đọc đều kiểm tra biên** với số byte thật sự có trong buffer. Không bao giờ ép kiểu con trỏ buffer thành struct header rồi đọc thẳng (tránh lỗi alignment và tràn); đọc từng trường bằng `memcpy` hoặc hàm helper rồi `ntohs`/`ntohl`. Parse lỗi thì tăng `malformed`, không bao giờ crash hay abort.

Kết quả parse là:

```c
struct pkt_info {
    uint32_t src_ip, dst_ip;      /* network byte order */
    uint8_t  proto;               /* IPPROTO_TCP / IPPROTO_ICMP */
    uint32_t l3_len;              /* byte dùng cho bộ đếm, xem dưới */
    union {
        struct { uint16_t sport, dport; uint8_t flags; } tcp;   /* port: network order */
        struct { uint8_t type, code; uint16_t id; } icmp;       /* id: network order */
    } l4;
};
```

**Ethernet**
- Cần ≥ 14 byte. EtherType tại offset 12.
- `0x8100` (VLAN): bỏ 4 byte tag, đọc EtherType bên trong (chỉ một lớp tag).
- Khác `0x0800` → đếm `other`, dừng.

**IPv4**
- `version == 4`, `ihl >= 5`, `ihl * 4 <= bytes còn lại`, nếu không → `malformed`.
- `tot_len`: nếu `tot_len >= ihl * 4` và `tot_len <= bytes còn lại` thì dùng `tot_len` làm độ dài gói IP (phần thừa sau đó là padding Ethernet, bỏ qua). Nếu `tot_len == 0` (gói GSO cực lớn) thì dùng `độ dài thật - offset L3`. Các trường hợp khác → `malformed`.
- `l3_len` (dùng để cộng bytes) = độ dài gói IP vừa xác định, tính theo **độ dài thật** chứ không theo phần buffer đọc được.
- Fragment: nếu cờ MF bật hoặc fragment offset khác 0 → đếm `fragment`, dừng (fragment không phải đầu tiên không có header L4; MVP bỏ qua cả fragment đầu cho nhất quán).
- Protocol khác TCP và ICMP → đếm `other`, dừng.
- **Không kiểm tra checksum** (offload khiến checksum thường chưa được tính).

**TCP**
- Cần ≥ 20 byte. `doff >= 5` và `doff * 4 <= bytes còn lại của gói IP`, nếu không → `malformed`.
- Lấy sport, dport, flags (byte thứ 13: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20).

**ICMP**
- Cần ≥ 8 byte.
- Chỉ xử lý type 8 (echo request) và type 0 (echo reply); lấy `id` ở offset 4. Type khác → đếm `other`, dừng.

---

## 7. Tuple

```c
struct tuple {
    uint32_t src_ip;          /* network byte order */
    uint32_t dst_ip;
    union {
        struct { uint16_t sport, dport; } tcp;
        struct { uint16_t id; uint8_t type, code; } icmp;
    } u;
    uint8_t  proto;
    uint8_t  pad[3];
};                            /* 16 byte, dùng làm key của hash table */
```

- **Luôn `memset(&t, 0, sizeof t)` trước khi điền.** Tuple được hash và so sánh theo từng byte, rác trong padding hoặc trong phần union không dùng sẽ làm hai tuple giống nhau cho hash khác nhau.
- Với ICMP, `code` luôn 0.
- Giữ IP/port ở network byte order như trên dây; chỉ chuyển đổi khi in.

**Phép đảo (`tuple_invert`)**, giống `invert_tuple` của từng l4proto trong kernel:
- TCP: đổi chỗ IP, đổi chỗ port.
- ICMP echo: đổi chỗ IP, giữ `id`, **đổi type 8 ↔ 0**.

Đảo hai lần phải ra lại tuple ban đầu (có unit test).

---

## 8. Cấu trúc dữ liệu

### 8.1 Connection

```c
enum ct_dir { CT_DIR_ORIG = 0, CT_DIR_REPLY = 1 };

struct tuple_hash {
    struct tuple     t;          /* key */
    uint8_t          dir;        /* CT_DIR_ORIG / CT_DIR_REPLY */
    struct conn     *ct;         /* trỏ ngược về connection chứa nó */
    UT_hash_handle   hh;
};

struct ct_counter { uint64_t packets, bytes; };

struct conn {
    struct tuple_hash th[2];     /* th[0] = orig, th[1] = reply */
    uint16_t          status;    /* bit CT_S_* bên dưới */
    uint8_t           tcp_state; /* enum tcp_state, 0 với ICMP */
    uint8_t           tcp_fin_dir; /* chiều gửi FIN đầu tiên */
    uint64_t          timeout_at;  /* ms, CLOCK_MONOTONIC */
    uint64_t          created_at;
    struct ct_counter cnt[2];    /* theo chiều */
    struct conn      *next_free; /* dùng khi nằm trong free list */
};
```

Mỗi connection đóng góp **hai** entry (`th[0]`, `th[1]`) vào **cùng một** hash table. Lookup gói bằng tuple của chính nó: khớp `th[0]` là chiều orig, khớp `th[1]` là chiều reply. Một lần lookup biết luôn connection và chiều.

Thao tác với uthash (một bảng toàn cục `struct tuple_hash *ct_table`):

```c
HASH_FIND(hh, ct_table, &key, sizeof(struct tuple), th);
HASH_ADD(hh, ct_table, t, sizeof(struct tuple), &c->th[i]);
HASH_DELETE(hh, ct_table, &c->th[i]);
```

### 8.2 Status bits (bền suốt đời connection)

| Bit | Giá trị | Ý nghĩa |
|---|---|---|
| `CT_S_SEEN_REPLY` | 1 << 0 | Đã thấy ít nhất một gói chiều reply |
| `CT_S_ASSURED` | 1 << 1 | Connection đã được xác nhận là thật (TCP vào ESTABLISHED). ICMP không bao giờ assured |
| `CT_S_DYING` | 1 << 2 | Đã đánh dấu chờ xóa; lookup và GC bỏ qua |
| `CT_S_SELF` | 1 << 3 | Tuple orig == tuple reply, chỉ `th[0]` có trong bảng |

Các bit chỉ bật, không tắt (trừ việc cả connection bị hủy). MVP chưa dùng `ASSURED` cho quyết định nào, nhưng vẫn phải đặt đúng để in ra và chuẩn bị cho early drop.

### 8.3 ctinfo (của từng gói, không lưu)

Tính ngay khi xử lý gói, dùng cho output và debug:
- `dir == ORIG` và chưa có `SEEN_REPLY` → `NEW`.
- Còn lại → `ESTABLISHED`.
- `dir == REPLY` → thêm cờ `IS_REPLY`.

Gói chiều reply đầu tiên bật `SEEN_REPLY` **trước** khi tính ctinfo, nên chính nó đã là `ESTABLISHED|IS_REPLY` (giống kernel: SYN+ACK đã là ESTABLISHED dù TCP mới ở SYN_RECV).

### 8.4 Pool

- Cấp phát một mảng `struct conn[max_conn]` lúc khởi động; nối tất cả vào free list (`next_free`).
- Tạo connection = lấy từ free list; hủy = `HASH_DELETE` các entry rồi trả về free list.
- Free list rỗng → **bảng đầy**: không tạo connection, tăng `table_full`, bỏ qua gói (tracker chỉ quan sát nên "bỏ qua" nghĩa là không theo dõi).

---

## 9. Xử lý một gói

```
now = monotonic_ms()
pi  = parse(frame)                       ; lỗi/không hỗ trợ → đã đếm, return
key = tuple_from_pkt(pi)
th  = HASH_FIND(key)

if th && (th->ct->status & DYING): th = NULL   ; (không nên xảy ra, phòng thủ)
if th && th->ct->timeout_at <= now:            ; kiểm tra lười
        destroy(th->ct, reason="timeout"); th = NULL

if th:
    c = th->ct; dir = th->dir
    if proto == TCP && is_reopen(c, pi):       ; xem 10.4
        destroy(c, reason="reopen"); th = NULL
        goto create
    if dir == REPLY: c->status |= SEEN_REPLY
    proto_update(c, dir, pi, now)              ; state machine + refresh timeout
    c->cnt[dir].packets++, c->cnt[dir].bytes += pi.l3_len
    return

create:
    if !proto_may_create(pi): stats.invalid++, return
        ; TCP: chỉ flags == SYN (không ACK, không RST/FIN)
        ; ICMP: chỉ type 8
    c = pool_alloc(); if !c: stats.table_full++, return
    c->th[0].t = key; c->th[1].t = tuple_invert(key)
    if th[0].t == th[1].t (memcmp): c->status |= SELF, chỉ HASH_ADD th[0]
    else HASH_ADD cả th[0] và th[1]
    proto_init(c, pi, now)                     ; state + timeout ban đầu
    cnt[ORIG] += gói này
    emit [NEW]
```

Với `CT_S_SELF`, mọi gói đều khớp `th[0]` nên đều cộng vào chiều orig; `SEEN_REPLY` không bao giờ bật. Đây là hành vi chấp nhận được.

---

## 10. Giao thức

### 10.1 ICMP echo

- Tạo connection: chỉ echo request (type 8). Echo reply không có entry → `invalid`.
- Không có state machine; mỗi gói làm mới `timeout_at = now + 30s`.
- Không bao giờ đặt `ASSURED`.
- Hai tiến trình ping song song dùng `id` khác nhau → hai connection riêng.

### 10.2 Phân loại flag TCP

Thứ tự ưu tiên (lấy lớp đầu tiên khớp):

| Lớp | Điều kiện |
|---|---|
| `F_RST` | RST bật |
| `F_SYNACK` | SYN và ACK bật |
| `F_SYN` | SYN bật, ACK tắt |
| `F_FIN` | FIN bật |
| `F_ACK` | ACK bật |
| `F_NONE` | còn lại |

### 10.3 TCP state machine

Trạng thái: `SYN_SENT`, `SYN_RECV`, `ESTABLISHED`, `FIN_WAIT`, `LAST_ACK`, `TIME_WAIT`, `CLOSE`.

- `FIN_WAIT`: một bên đã gửi FIN (lưu chiều đó vào `tcp_fin_dir`).
- `LAST_ACK`: bên còn lại cũng đã gửi FIN.
- `TIME_WAIT`: đã thấy ACK cuối từ bên gửi FIN đầu tiên.

Implement bằng **hàm tra cứu dựa trên bảng / switch theo (state, lớp flag, chiều)**, không dùng if/else lồng nhiều tầng. Ô không có trong bảng = giữ nguyên state.

| State hiện tại | Chiều | Lớp flag | State mới | Ghi chú |
|---|---|---|---|---|
| SYN_SENT | orig | SYN | SYN_SENT | SYN gửi lại |
| SYN_SENT | reply | SYNACK | SYN_RECV | |
| SYN_SENT | bất kỳ | RST | CLOSE | Ví dụ: kết nối tới port đóng |
| SYN_RECV | reply | SYNACK | SYN_RECV | SYN+ACK gửi lại |
| SYN_RECV | orig | ACK | ESTABLISHED | Bật `ASSURED` |
| SYN_RECV | orig | FIN | FIN_WAIT | Bật `ASSURED`, `fin_dir = orig` |
| SYN_RECV | bất kỳ | RST | CLOSE | |
| ESTABLISHED | bất kỳ | FIN | FIN_WAIT | `fin_dir = chiều gói` |
| ESTABLISHED | bất kỳ | RST | CLOSE | |
| FIN_WAIT | ≠ fin_dir | FIN | LAST_ACK | Bên còn lại đóng |
| FIN_WAIT | bất kỳ | RST | CLOSE | |
| LAST_ACK | == fin_dir | ACK | TIME_WAIT | ACK cuối |
| LAST_ACK | bất kỳ | RST | CLOSE | |
| TIME_WAIT, CLOSE | | | giữ nguyên | Trừ trường hợp reopen (10.4) |

Gói không làm thay đổi state vẫn được đếm và vẫn làm mới timeout theo state hiện tại. Gói nằm ở ô "vô lý" (ví dụ SYN chiều reply ở SYN_SENT, tức simultaneous open) thì vẫn đếm vào connection nhưng tăng thêm `tcp_unexpected` để theo dõi.

Mỗi khi state thay đổi → emit `[UPDATE]`.

### 10.4 Reopen (dùng lại 5-tuple)

Nếu gói khớp một connection đang ở `TIME_WAIT` hoặc `CLOSE`, và lớp flag là `F_SYN`, thì đây là kết nối mới dùng lại đúng 5-tuple: hủy connection cũ (`[DESTROY]` với lý do `reopen`) rồi tạo connection mới từ gói này, với tuple của gói làm orig (kể cả khi gói khớp ở chiều reply của entry cũ, tức hai bên đổi vai).

### 10.5 Timeout

| State | Timeout |
|---|---|
| SYN_SENT | 120 s |
| SYN_RECV | 60 s |
| ESTABLISHED | 432000 s (5 ngày, chỉnh bằng `-e`) |
| FIN_WAIT | 120 s |
| LAST_ACK | 30 s |
| TIME_WAIT | 120 s |
| CLOSE | 10 s |
| ICMP | 30 s |

Mỗi gói thuộc connection: `timeout_at = now + timeout(state sau khi cập nhật)`.

---

## 11. GC, vòng lặp chính, tín hiệu và output

### 11.1 Thời gian
Mọi mốc thời gian dùng `clock_gettime(CLOCK_MONOTONIC)` quy về milli giây.

### 11.2 Vòng lặp chính
- `poll()` trên socket với timeout tính sao cho GC chạy khoảng mỗi 1000 ms, kể cả khi không có gói nào.
- Khi socket readable: đọc hết các gói đang có (lặp `recvfrom` tới `EAGAIN`), giới hạn tối đa ví dụ 256 gói mỗi vòng để GC không bị bỏ đói.
- Mỗi giây chạy GC: duyệt bảng bằng `HASH_ITER`, connection nào `timeout_at <= now` thì hủy (`[DESTROY]` lý do `timeout`). Mỗi connection có hai entry trong bảng, nên chỉ xử lý khi gặp entry `dir == ORIG` (hoặc `SELF`), và dùng bản iterate an toàn với xóa (`HASH_ITER` cho phép xóa phần tử hiện tại; xóa `th[1]` là phần tử khác thì phải cẩn thận: cách an toàn là gom connection hết hạn vào một danh sách tạm rồi hủy sau khi duyệt xong).

### 11.3 Tín hiệu
- Handler chỉ đặt cờ `volatile sig_atomic_t`; **không `printf` trong handler**.
- `SIGINT`/`SIGTERM`: thoát vòng lặp, dump bảng lần cuối, in thống kê, dọn dẹp.
- `SIGUSR1`: dump bảng.
- `poll()` bị ngắt trả về `EINTR` → kiểm tra cờ rồi lặp tiếp.

### 11.4 Định dạng output

Bắt chước `conntrack -E` / `conntrack -L` để dễ so sánh:

```
[NEW]     tcp  6 120 SYN_SENT src=10.10.0.2 dst=10.10.0.1 sport=40312 dport=5000 [UNREPLIED] src=10.10.0.1 dst=10.10.0.2 sport=5000 dport=40312
[UPDATE]  tcp  6 60 SYN_RECV src=10.10.0.2 dst=10.10.0.1 sport=40312 dport=5000 src=10.10.0.1 dst=10.10.0.2 sport=5000 dport=40312
[UPDATE]  tcp  6 432000 ESTABLISHED src=... [ASSURED]
[DESTROY] tcp  6 TIME_WAIT src=... packets=12 bytes=1034 src=... packets=10 bytes=880 [ASSURED] reason=timeout
[NEW]     icmp 1 30 src=10.10.0.2 dst=10.10.0.1 type=8 code=0 id=4242 [UNREPLIED] src=10.10.0.1 dst=10.10.0.2 type=0 code=0 id=4242
```

- Cột thứ ba là số giây còn lại tới timeout.
- `[UNREPLIED]` khi thiếu `SEEN_REPLY`, `[ASSURED]` khi có `ASSURED`.
- `[DESTROY]` in bộ đếm từng chiều và `reason=timeout|reopen|shutdown`.
- Dump bảng (SIGUSR1/thoát) dùng cùng định dạng, không có tag sự kiện, kèm packets/bytes.

### 11.5 Thống kê khi thoát

```
packets_seen  other  malformed  fragment  invalid  table_full  tcp_unexpected
conns_created  conns_destroyed  conns_active
kernel: tp_packets tp_drops
```

---

## 12. Milestone

1. **Capture + parse**: mở socket đúng mục 5, parse đúng mục 6, in mỗi gói một dòng (`proto src:port -> dst:port flags len`). Kiểm chứng bằng cách so với `tcpdump -ni veth-h`.
2. **Tuple + bảng + ICMP**: pool, hash table hai entry/connection, ICMP echo, `[NEW]`/`[DESTROY]`, GC quét mỗi giây, kiểm tra lười.
3. **TCP state machine**: phân loại flag, bảng chuyển state, reopen, timeout theo state, `[UPDATE]`.
4. **Tín hiệu + dump + thống kê**: SIGUSR1, SIGINT, `PACKET_STATISTICS`, tham số dòng lệnh đầy đủ.
5. **Unit test**: xem mục 14.

---

## 13. Nâng cấp sau (không làm trong MVP)

- **GC O(1)**: danh sách liên kết đôi theo từng lớp timeout, xếp theo thời điểm refresh; refresh = chuyển về cuối, hết hạn = xem đầu danh sách. Phương án khác để so sánh: timing wheel, min-heap lười, quét từng phần kiểu `gc_worker` của kernel.
- **Early drop**: bảng đầy thì hủy một connection chưa `ASSURED` thay vì bỏ connection mới.
- **Loose mode** (`--loose`): gói TCP giữa chừng (không phải RST/FIN/SYN+ACK) cũng được tạo connection ở ESTABLISHED.
- UDP, IPv6, ICMP error (RELATED), `PACKET_MMAP`.

---

## 14. Kiểm thử

### 14.1 Unit test (không cần root, không cần mạng)
- `test_parse`: frame tự dựng bằng mảng byte: hợp lệ TCP/ICMP; VLAN; EtherType khác; IPv4 `ihl < 5`; `tot_len` vượt buffer; frame có padding; fragment; TCP `doff` sai; frame cụt ở từng tầng. Không được crash, đúng bộ đếm.
- `test_tuple`: invert hai lần ra lại chính nó; ICMP đổi type 8↔0; tuple self (orig == reply) được phát hiện; padding luôn bằng 0.
- `test_tcp_sm`: từng dòng của bảng 10.3; chuỗi đầy đủ SYN → SYN+ACK → ACK → FIN → FIN → ACK ra TIME_WAIT; SYN → RST ra CLOSE; reopen từ TIME_WAIT.

### 14.2 Kịch bản trên topology 1

Chạy `sudo conntrack -E` song song để đối chiếu.

| Kịch bản | Lệnh | Kỳ vọng |
|---|---|---|
| Ping | `ip netns exec ft-client ping -c 3 10.10.0.1` | 1 conn ICMP, 3 gói mỗi chiều, không ASSURED, DESTROY sau ~30 s |
| Hai ping song song | hai lệnh ping cùng lúc | 2 conn, khác `id` |
| TCP đóng gọn | host: `nc -lk 5000`; client: `nc 10.10.0.1 5000`, gõ vài dòng, Ctrl+D | NEW → SYN_RECV → ESTABLISHED [ASSURED] → FIN_WAIT → LAST_ACK → TIME_WAIT → DESTROY |
| Port đóng | client: `nc 10.10.0.1 5999` | SYN_SENT → CLOSE, không ASSURED |
| Client bị giết | `kill -9` tiến trình nc client | Ở ESTABLISHED tới khi hết timeout (chạy với `-e 30`) |
| Khởi động giữa chừng | chạy `iperf3 -c 10.10.0.1 -t 30`, bật tracker ở giây thứ 10 | Strict: không có conn, gói đếm vào `invalid` |
| Bảng đầy | `-m 4`, mở 6 kết nối `nc` | 4 conn, `table_full` tăng |
| Offload | `topo1.sh up nooffload` so với mặc định | Số packets khác nhau, tổng bytes tương đương |

---

## 15. Ghi chú implement

(Agent implement ghi vào đây các quyết định nhỏ đã tự đưa ra khi spec không nói rõ.)