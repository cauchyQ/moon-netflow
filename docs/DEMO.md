# MoonNetFlow 终端演示

> 以下为真实终端输出（Windows 11，moon 0.1.20261207），在仓库根目录执行；`demo.cap` 为合成的 sampled 场景（采样间隔 100），`--scale` 按采样率还原计数。

```console
$ moon run --target js cmd/main -- mkv9 demo.cap sampled 200 42
已写出场景 sampled-v9: 11 个数据报到 demo.cap
$ moon run --target js cmd/main -- replay demo.cap
{"datagrams":11,"records":200,"malformed":0,"sequence_gaps":2,"unknown_templates":0}
$ moon run --target js cmd/main -- replay demo.cap --records > demo.jsonl
$ python tools/oracle.py check-capture demo.cap demo.jsonl
ok: 200 v9 records match field by field
$ moon run --target js cmd/main -- report demo.cap 3 table --scale
按字节数 Top-N
key                                  packets  octets   flows
10.0.0.2:39451 -> 10.0.1.20:443      6600     4988200  1    
10.0.1.10:38045 -> 192.168.1.51:443  1600     4984400  1    
172.16.0.8:57449 -> 10.0.0.3:443     6800     4976000  1    

按包数 Top-N
key                                  packets  octets   flows
172.16.0.8:44049 -> 10.0.0.3:443     10000    288800   1    
10.0.1.10:11917 -> 192.168.1.51:443  10000    810000   1    
10.0.0.3:7812 -> 10.0.0.2:443        9900     3796700  1    

发送端 Top-N
key        packets  octets    flows
10.0.0.2   113000   79501000  25   
10.0.1.10  133600   73817200  25   
10.0.0.3   142300   73232700  25   

接收端 Top-N
key           packets  octets    flows
10.0.1.20     113000   79501000  25   
192.168.1.51  133600   73817200  25   
10.0.0.2      142300   73232700  25   

端口 Top-N
key      packets  octets     flows
TCP/443  1025600  526805200  200  

协议分布
key  packets  octets     flows
TCP  1025600  526805200  200  

总计: 流 200，包 1025600，字节 526805200
$ moon run --target js cmd/bench
[{"workload":"v9-retransmit-replay","ms":101.8,"datagrams":1000,"records":10000,"malformed":0},{"workload":"v5-batch-parse","ms":26.5,"datagrams":334,"records":10000,"malformed":0},{"workload":"report-aggregation","ms":124.4,"datagrams":500,"records":1016,"malformed":0},{"workload":"ipv6-v9-decode","ms":49.1,"datagrams":250,"records":5000,"malformed":0}]
```

