# Smart-EPB 車載 CAN 安全閘道器（3-ECU）

硬體：ESP32 × 3 + MCP2515（8 MHz 晶振）｜CAN 速率：`500 kbps`｜序列埠鮑率：`115200`｜函式庫：`MCP_CAN_lib`

- **ECU #1（安全閘道器）**：`ecu1_security_gateway/ecu1_security_gateway.ino`（Grafcet0~3、MAC+G1+G2 防禦、UART2 接 UI）
- **ECU #2（動力總成模擬器）**：`ecu2_powertrain_sim/ecu2_powertrain_sim.ino`（驗證 `0x101`、回報 `0x102`；序列埠熱鍵 `1`/`0`/`a`/`r`/`s`）
- **ECU #3（外部攻擊節點）**：`ecu3_can_attacker/ecu3_can_attacker.ino`（`1`/BOOT/P27 連續 2 秒假冒 `0x101`；`2`/P26 重放舊 `0x101`）

接線：MCP2515 SPI 皆為 `CS=5, SCK=18, MISO=19, MOSI=23, INT=4`（5V、共地、匯流排兩端 120 Ω）；ECU #1 UART2 為 `TX=17, RX=16`。
