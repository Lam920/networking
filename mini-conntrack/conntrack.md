# Overview
- Mỗi connection IPv4/v6 đi qua CT hook (PREROUTING ~ 200), CT sẽ xác định conntrack nào thuộc về skb này, sau đó
conntrack sẽ assign: skb->_nfct = strict nf_conn + ctinfo ==> `stateful packet filtering`

- Khi packet được gửi liên tục, `ct system` sẽ phân tích STATE của conntrack entry bằng cách phân tích OSI layer 3 và 4

- Có 2 variables lưu STATE information:
    + ctinfo ~ nftables: ct state ...
    + status (16 bits): ~ `struct nf_conn` ~ nftables: ct status ... : biến này thể hiện status của conntrack_entry được theo dõi: 



- Khi đi qua được `help + confirm` ==> `status = IPS_CONFIRMED`
- Nhận được bản tin reply ==> `status = IPS_CONFIRMED | IPS_SEEN_REPLY`

- Về TCP, conntrack ko biết được trạng thái TCP connections mà nó chỉ đoán dựa vào phân tích payload bản tin.
"String array tcp_conntrack_names[] contains textual representations of all possible states: SYN_SENT, SYN_RECV, ESTABLISHED, FIN_WAIT, CLOSE_WAIT, LAST_ACK, TIME_WAIT, CLOSE and SYN_SENT2."

- Connection được thiết lập thì set `IPS_ASSURED` bit

Thus, be aware that when you see ESTABLISHED in the output of conntrack -L, then this is NOT the one that Nftables expression ct state established matches to! That expression matches to the value of ctinfo. A ct tracked connection is already considered to be established, once traffic is seen both ways. The ct system does not wait for the TCP handshake to finish. It sets ctinfo to IP_CT_ESTABLISHED_REPLY when it sees the very first valid reply packet, usually a TCP SYN ACK.

- "ESTABLISHED" trong conntrack -L thể hiện TCP connection state ==> ASSURED bit được set
- "ct state ESTABLISHED": The ct system sets this for a packet which belongs to an already tracked connection and which meets all of the following criteria:
    + packet is not the first one seen for that connection
    + packet is flowing in original direction (= same direction as first packet seen for that connection)
    + packets have already been seen in both directions for this connection, prior to this packet
