// ============================================================================
// 專案：Smart-EPB 車載安全閘道控制器 (ECU #1 - 3-ECU 冒充/重放簽章防禦定稿版)
// 原檔名：ESP1-core
// 架構：MIAT 方法論 + IDEF0 (A0~A3) + 階層式 Grafcet (Grafcet0~Grafcet3)
// 硬體接線：
//   - MCP2515 SPI : CS=P5, SCK=P18, MISO(SO)=P19, MOSI(SI)=P23, INT=P4 (8MHz, 500kbps)
//   - ESP32-S3 UI : P17 (TX2) -> S3 腳位 18, P16 (RX2) <- S3 腳位 17, GND <-> GND
// 搭配：
//   - ECU #2 (ecu2_powertrain_sim)：含 SHARED_KEY / 0x10F 同步與防卡死自我診斷版
//   - ECU #3 (ecu3_can_attacker)  ：連續 2 秒冒充 0x101 / 重放舊 0x101 攻擊端
// ============================================================================

#include <Arduino.h>
#include <SPI.h>
#include <mcp_can.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>

#define CAN_CS_PIN      5
#define CAN_INT_PIN     4
#define UI_UART_RX_PIN  16
#define UI_UART_TX_PIN  17
#define LED_STATUS_PIN  2

MCP_CAN CAN0(CAN_CS_PIN);

// --- 共享密鑰與輕量認證碼 MAC-lite (僅 ECU #1 與 ECU #2 擁有；ECU #3 無此密鑰) ---
// 注意：此為課程實驗展示用硬編碼密鑰，量產車載環境應改用 HSM / SHE / AUTOSAR SecOC
static const uint32_t SHARED_KEY = 0x9E3779B9UL;

uint16_t calcAuthTag(const uint8_t d[6]) {
  uint32_t h = SHARED_KEY ^ 0xA5C35A3CUL;
  for (int i = 0; i < 6; i++) {
    h ^= d[i];
    h *= 16777619UL;
    h ^= (h >> 13);
  }
  h ^= (h >> 16);
  return (uint16_t)(h & 0xFFFFU);
}

// --- 階層式 Grafcet 狀態變數 (對應 IDEF0 A0~A3) ---
uint8_t x0 = 1, x1 = 0, x2 = 0, x3 = 0;       // Grafcet0 (A0 系統總控)
uint8_t x10 = 0, x11 = 0;                     // Grafcet1 (A1 通訊與遙測)
uint8_t x20 = 0, x21 = 0, x22 = 0;            // Grafcet2 (A2 CAN 資安審查)
uint8_t x30 = 0, x31 = 0, x32 = 0, x33 = 0;   // Grafcet3 (A3 兩階段安全駐停)

// --- 跨模組正交事件旗標 (唯讀同步介面) ---
char     CMD[24]            = "";
bool     uartFrameReady     = false;
bool     cmdParsed          = false;
bool     canEventReady      = false;
bool     anomalyDetected    = false;
bool     secBreach          = false;
bool     resetDone          = false;

// --- 資料面 (Datapath) 私有狀態變數 ---
int32_t  defenseEnabled     = 0;     // 0=無防禦對照組, 1=啟用簽章+序號+IDS防禦
int32_t  breachReason       = 0;     // 1: G1 假冒 0x101 (簽章錯/暴衝), 2: G2 重放舊 0x101
int32_t  hwPedalPct         = 0;
int32_t  rxCanThrottle      = 0;
uint32_t rxCanId            = 0x101;
uint16_t rxCanFreshness     = 0;
bool     rxTagValid         = true;
uint16_t lastFreshnessOk    = 10;
uint16_t txFreshnessSeq     = 11;
int32_t  wheelSpeed         = 0;     // 由 ECU #2 經實體 CAN 0x102 回報
int32_t  serviceBrakeOn     = 0;     // 駕駛緊急煞車減速旗標 (僅行駛中 x2==1 生效)

int32_t  gearDrive          = 0;
int32_t  effThrottle        = 0;
int32_t  epbLocked          = 1;
int32_t  hazardOn           = 0;
uint32_t spoofBlockedCnt    = 0;
uint32_t latencyUs          = 0;
uint32_t canTxCnt           = 0;
uint32_t canRxCnt           = 0;

uint32_t lastCanRxMs        = 0;
bool     canLinkAlive       = false;
uint32_t lastCapturedId     = 0x101;
char     lastCapturedHex[32]= "00 00 01 00 00 0B 00 00";

static char uartLineBuf[96];
static unsigned long lastParsedCmdSeq = 0;

// ============================================================================
// 資料面 (Datapath)：MCP2515 硬體驅動與運算單元
// ============================================================================
void Datapath_MCP2515_Init(void) {
  pinMode(CAN_INT_PIN, INPUT);
  if (CAN0.begin(MCP_ANY, CAN_500KBPS, MCP_8MHZ) == CAN_OK) {
    CAN0.setMode(MCP_NORMAL);
    Serial.println("[ECU#1-HW] MCP2515 初始化成功 (500 kbps, 8MHz 晶振, NORMAL 模式)");
  } else {
    Serial.println("[ECU#1-HW] ERROR: MCP2515 初始化失敗，請檢查 SPI 接線與 5V 供電！");
  }
}

bool CAN_SendFrame(uint16_t stdId, const uint8_t data[8]) {
  return (CAN0.sendMsgBuf(stdId, 0, 8, (byte *)data) == CAN_OK);
}

// 僅供實驗室 A/B 對照組同步開關狀態給 ECU #2 (0x10F)；真實汽車防禦永遠常開
void Datapath_SendDemoDefMode(void) {
  uint8_t msg[8] = {(uint8_t)(defenseEnabled ? 1 : 0), 0, 0, 0, 0, 0, 0, 0};
  CAN_SendFrame(0x10F, msg);
}

void Datapath_FormatHex(const uint8_t data[8], char *outBuf, size_t outSize) {
  snprintf(outBuf, outSize, "%02X %02X %02X %02X %02X %02X %02X %02X",
           data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7]);
}

uint16_t Datapath_CRC16(const uint8_t *data, size_t len) {
  uint16_t crc = 0xFFFFU;
  for (size_t i = 0; i < len; i++) {
    crc ^= (uint16_t)((uint16_t)data[i] << 8);
    for (uint8_t b = 0; b < 8; b++) {
      crc = (crc & 0x8000U) ? (uint16_t)((crc << 1) ^ 0x1021U) : (uint16_t)(crc << 1);
    }
  }
  return crc;
}

// 三維度正交資安規則引擎 (簽章 MAC + 規則 G1 踏板一致性 + 規則 G2 新鮮度防重放)
void Datapath_EvalRules_G1G2(void) {
  if (defenseEnabled == 0) {
    anomalyDetected = false;
    return;
  }

  uint32_t cycStart = ESP.getCycleCount();

  // 認證層：Byte 6-7 金鑰簽章不符 (外部假冒 0x101)
  bool badTag        = !rxTagValid;
  // 規則 G1：實體踏板開度與 CAN 請求油門差值大於 12%
  bool anomG1_Spike  = (abs(rxCanThrottle - hwPedalPct) > 12);
  // 規則 G2：新鮮度計數器小於或等於上一次合法序號 (側錄重放，支援 16-bit 繞回)
  bool anomG2_Replay = ((int16_t)(rxCanFreshness - lastFreshnessOk) <= 0);

  uint32_t cycDiff = ESP.getCycleCount() - cycStart;

  if (badTag || anomG1_Spike || anomG2_Replay) {
    anomalyDetected = true;
    spoofBlockedCnt++;
    // 優先把「假簽章或高油門暴衝」標為 1 (G1)，「真簽章但舊序號」標為 2 (G2)
    breachReason = (badTag || anomG1_Spike) ? 1 : 2;

    uint32_t us = cycDiff / ESP.getCpuFreqMHz();
    if (latencyUs == 0) latencyUs = (us == 0) ? 1U : us;

    Serial.printf("[CAN-IDS-INTERCEPT] 偵測外部 0x101 入侵！HEX=[%s] | Thr=%ld%% (踏板=%ld%%) | Seq=%u (last=%u) | TagOK=%d | 判定=%s | 延遲=%lu us\n",
                  lastCapturedHex,
                  (long)rxCanThrottle, (long)hwPedalPct,
                  rxCanFreshness, lastFreshnessOk, (int)rxTagValid,
                  (breachReason == 2) ? "REPLAY_ATTACK(G2)" : "SPOOF_0x101(G1)",
                  (unsigned long)latencyUs);
  } else {
    anomalyDetected = false;
  }
}

void Datapath_ParseUartCommand(void) {
  char *star = strrchr(uartLineBuf, '*');
  if (!star || strlen(star) != 5) return;
  *star = '\0';
  uint16_t rxCrc   = (uint16_t)strtoul(star + 1, NULL, 16);
  uint16_t calcCrc = Datapath_CRC16((const uint8_t *)uartLineBuf, strlen(uartLineBuf));
  if (rxCrc != calcCrc) return;

  unsigned long seq = 0;
  char type[24] = {0};
  long val = 0;
  if (sscanf(uartLineBuf, "CMD,%lu,%23[^,],%ld", &seq, type, &val) == 3) {
    if (seq == lastParsedCmdSeq) return;
    lastParsedCmdSeq = seq;

    if (strcmp(type, "DEF") == 0) {
      defenseEnabled = (val != 0) ? 1 : 0;
      if (defenseEnabled == 1 && x1 == 1) rxCanThrottle = 0;
      Datapath_SendDemoDefMode();
      Serial.printf("[UI-CMD] 防禦總開關切換為：%s\n", defenseEnabled ? "ON (啟用 MAC+G1+G2 保護)" : "OFF (無防禦對照組)");
    } else if (strcmp(type, "AUTO") == 0) {
      if (x1 == 1) {
        serviceBrakeOn = 0;
        hwPedalPct = 35; rxCanThrottle = 35; rxCanId = 0x101;
        lastCapturedId = 0x101;
        strcpy(CMD, "AUTO");
      }
    } else if (strcmp(type, "BRAKE") == 0) {
      if (x2 == 1 && wheelSpeed > 0) {
        serviceBrakeOn = 1;
        hwPedalPct = 0;
        rxCanThrottle = 0;
        effThrottle = 0;
        strcpy(CMD, "BRAKE");
      }
    } else if (strcmp(type, "RST") == 0) {
      if (x32 == 1) {
        strcpy(CMD, "RST");
      }
    } else if (strcmp(type, "ATK_SPIKE") == 0 || strcmp(type, "ATK_REPLAY") == 0) {
      Serial.println("[UI-INFO] 已升級為 3-ECU 獨立架構：請直接按 ECU #3 按鍵，或在 ECU #3 序列埠輸入 1/2 發動攻擊。");
    }
  }
}

// ============================================================================
// 控制面 (Control Plane)：階層式 Grafcet0 ~ Grafcet3
// ============================================================================
void action1(void) {
  if (x11 == 1) { Datapath_ParseUartCommand(); cmdParsed = true; }
}
void grafcet1(void) {
  if (x10 == 1 && uartFrameReady) { x10 = 0; x11 = 1; uartFrameReady = false; }
  else if (x11 == 1 && cmdParsed) { x11 = 0; x10 = 1; cmdParsed = false; }
  action1();
}

void action2(void) {
  if (x21 == 1) Datapath_EvalRules_G1G2();
  else if (x22 == 1) secBreach = true;
}
void grafcet2(void) {
  if (x20 == 1 && canEventReady) { x20 = 0; x21 = 1; canEventReady = false; }
  else if (x21 == 1 && !anomalyDetected) { x21 = 0; x20 = 1; }
  else if (x21 == 1 && anomalyDetected)  { x21 = 0; x22 = 1; secBreach = true; }
  else if (x22 == 1 && !secBreach)       { x22 = 0; x20 = 1; anomalyDetected = false; }
  action2();
}

void action3(void) {
  if (x31 == 1) {
    // 階段一：斷油＋雙黃燈警示滑行減速，刻意保持 EPB 釋放避免高速抱死甩尾
    gearDrive = 1; effThrottle = 0; epbLocked = 0; hazardOn = 1; serviceBrakeOn = 0;
  } else if (x32 == 1) {
    // 階段二：車速 < 2 km/h，切入 P 檔並機械抱死 EPB，鎖存故障直到授權碼 2026 解除
    gearDrive = 0; effThrottle = 0; epbLocked = 1; hazardOn = 1; serviceBrakeOn = 0;
  } else if (x33 == 1) {
    // 授權碼 2026 驗證通過後清除故障鎖存並完整復歸 Grafcet2
    hwPedalPct = 0; rxCanThrottle = 0; rxCanId = 0x101; lastCapturedId = 0x101;
    breachReason = 0; latencyUs = 0; secBreach = false; resetDone = true;
    anomalyDetected = false; canEventReady = false;
    x20 = 1; x21 = 0; x22 = 0;
    strcpy(CMD, "");
  }
}
void grafcet3(void) {
  if (x30 == 1 && secBreach) { x30 = 0; x31 = 1; }
  else if (x31 == 1 && wheelSpeed < 2) { x31 = 0; x32 = 1; }
  else if (x32 == 1 && strcmp(CMD, "RST") == 0) { x32 = 0; x33 = 1; }
  else if (x33 == 1 && resetDone && !secBreach) { x33 = 0; }
  action3();
}

void action0(void) {
  if (x1 == 1) {
    gearDrive = 0; effThrottle = 0; rxCanThrottle = 0; epbLocked = 1; hazardOn = 0; serviceBrakeOn = 0;
  } else if (x2 == 1) {
    gearDrive = 1; epbLocked = 0; hazardOn = 0;
    // 【修正關鍵】ECU #1 永遠只輸出自己認定的真實踏板油門 (35%)，絕不自行鎖死成假 100%！
    // - DEF=OFF 時：ECU #3 以 10ms 連發假 0x101 (100%) 在真實銅線上壓過 ECU #1 (20ms, 35%) 造成真實暴衝
    // - DEF=ON  時：ECU #1 聽到假 0x101 立刻跳進 Step 3 強制輸出 0% 斷油
    effThrottle = (serviceBrakeOn == 1) ? 0 : hwPedalPct;
  }
  grafcet1();
  if (x2 == 1 || x22 == 1) grafcet2();
  if (x3 == 1) grafcet3();
}
void grafcet0(void) {
  if (x0 == 1 && (1)) { x0 = 0; x1 = 1; x10 = 1; x20 = 1; }
  else if (x1 == 1 && strcmp(CMD, "AUTO") == 0) { x1 = 0; x2 = 1; strcpy(CMD, ""); }
  else if (x2 == 1 && secBreach) { x2 = 0; x3 = 1; x30 = 1; }
  else if (x2 == 1 && serviceBrakeOn == 1 && wheelSpeed < 2) {
    x2 = 0; x1 = 1; serviceBrakeOn = 0; strcpy(CMD, "");
    hwPedalPct = 0; rxCanThrottle = 0; rxCanId = 0x101; lastCapturedId = 0x101;
  }
  else if (x3 == 1 && resetDone && !secBreach && x33 == 0) {
    x3 = 0; x1 = 1; resetDone = false;
  }
  action0();
}

// ============================================================================
// 週期性通訊與硬體證據輸出
// ============================================================================
void Datapath_CAN_SendTorque(void) {
  uint8_t txData[8] = {0};
  txData[0] = (uint8_t)gearDrive;
  txData[1] = (uint8_t)effThrottle;
  txData[2] = (uint8_t)epbLocked;
  txData[3] = (uint8_t)serviceBrakeOn;
  txData[4] = (uint8_t)(txFreshnessSeq >> 8);
  txData[5] = (uint8_t)(txFreshnessSeq & 0xFF);

  uint16_t tag = calcAuthTag(txData);   // 填入密鑰簽章 Byte 6-7
  txData[6] = (uint8_t)(tag >> 8);
  txData[7] = (uint8_t)(tag & 0xFF);

  if (CAN_SendFrame(0x101, txData)) {
    canTxCnt++;
    lastFreshnessOk = txFreshnessSeq;
    txFreshnessSeq++;                   // 任何狀態皆單調遞增，維持序號同步
  }
}

void Datapath_CAN_PollRx(void) {
  while (CAN0.checkReceive() == CAN_MSGAVAIL) {
    unsigned long rxId = 0;
    byte len = 0;
    byte rxData[8] = {0};
    CAN0.readMsgBuf(&rxId, &len, rxData);
    rxId &= 0x7FFUL;
    canRxCnt++;

    if (rxId == 0x102 && len >= 1) {
      wheelSpeed   = (int32_t)rxData[0];
      lastCanRxMs  = millis();
      canLinkAlive = true;
    } else if (rxId == 0x101 && len >= 8) {
      // MCP_NORMAL 不會收到自己發的 0x101 -> 收得到 100% 代表外部節點 ECU #3 在冒充或重放！
      if (x2 == 1 && serviceBrakeOn == 0) {
        uint16_t rxSeq  = ((uint16_t)rxData[4] << 8) | rxData[5];
        uint16_t rxTag  = ((uint16_t)rxData[6] << 8) | rxData[7];
        uint16_t expTag = calcAuthTag(rxData);

        rxCanId        = 0x101;
        rxCanThrottle  = (int32_t)rxData[1];
        rxCanFreshness = rxSeq;
        rxTagValid     = (rxTag == expTag);
        lastCapturedId = 0x101;
        Datapath_FormatHex(rxData, lastCapturedHex, sizeof(lastCapturedHex));
        canEventReady  = true;
      } else if (defenseEnabled == 1) {
        spoofBlockedCnt++;
      }
    }
  }

  if (millis() - lastCanRxMs > 300U) {
    canLinkAlive = false;
  }
}

void Datapath_UART_SendTelemetry(void) {
  char body[240], fullLine[260];
  uint8_t activeStep = (x1 == 1) ? 1 : ((x2 == 1) ? 2 : ((x31 == 1) ? 3 : 4));
  uint32_t vDiffMv = canLinkAlive ? 2020U : 0U;

  snprintf(body, sizeof(body),
    "STAT,%u,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%d,%ld,%lu,0,%lu,0,%lu,%lu,%lu,%d,0,1,%lu,2,%ld,%d,0,0x%03lX,%s",
    activeStep, (long)gearDrive, (long)serviceBrakeOn, (long)rxCanThrottle, (long)effThrottle, (long)hwPedalPct,
    (long)wheelSpeed, (long)epbLocked, (x3 == 1 ? 1 : 0), (long)breachReason,
    (unsigned long)latencyUs, (unsigned long)spoofBlockedCnt, (unsigned long)lastFreshnessOk,
    (unsigned long)canTxCnt, (unsigned long)canRxCnt,
    (canLinkAlive ? 1 : 0), (unsigned long)vDiffMv,
    (long)hazardOn, (defenseEnabled == 0 ? 1 : 0),
    (unsigned long)lastCapturedId, lastCapturedHex);

  uint16_t crc = Datapath_CRC16((const uint8_t *)body, strlen(body));
  snprintf(fullLine, sizeof(fullLine), "%s*%04X\r\n", body, (unsigned int)crc);
  Serial2.print(fullLine);
}

void Datapath_UART_PollRx(void) {
  static uint8_t idx = 0;
  while (Serial2.available()) {
    char ch = (char)Serial2.read();
    if (ch == '\n' || ch == '\r') {
      if (idx > 0) {
        uartLineBuf[idx] = '\0';
        idx = 0;
        uartFrameReady = true;
      }
    } else if (idx < sizeof(uartLineBuf) - 1) {
      uartLineBuf[idx++] = ch;
    }
  }
}

void setup() {
  pinMode(LED_STATUS_PIN, OUTPUT);
  Serial.begin(115200);
  Serial2.begin(115200, SERIAL_8N1, UI_UART_RX_PIN, UI_UART_TX_PIN);
  Datapath_MCP2515_Init();
}

void loop() {
  static uint32_t lastCanMs = 0, lastDefMs = 0, lastTelMs = 0, lastLedMs = 0, lastProofMs = 0;
  uint32_t now = millis();

  Datapath_UART_PollRx();
  Datapath_CAN_PollRx();
  grafcet0();

  if (now - lastCanMs >= 20U)  { lastCanMs = now; Datapath_CAN_SendTorque(); }
  if (now - lastDefMs >= 200U) { lastDefMs = now; Datapath_SendDemoDefMode(); }
  if (now - lastTelMs >= 100U) { lastTelMs = now; Datapath_UART_SendTelemetry(); }

  if (now - lastProofMs >= 1000U) {
    lastProofMs = now;
    Serial.printf("[MCP2515-HW-PROOF] CAN_Link=%s | DEF=%s | TX(0x101)=%lu RX=%lu | ECU#2_Speed=%ld km/h | Blocked=%lu\n",
                  canLinkAlive ? "ONLINE(ACK_OK)" : "DISCONNECTED!",
                  defenseEnabled ? "ON" : "OFF",
                  (unsigned long)canTxCnt, (unsigned long)canRxCnt,
                  (long)wheelSpeed, (unsigned long)spoofBlockedCnt);
  }

  uint32_t ledPeriod = (x3 == 1) ? 100U : ((x2 == 1) ? 1000U : 500U);
  if (now - lastLedMs >= ledPeriod) {
    lastLedMs = now;
    digitalWrite(LED_STATUS_PIN, !digitalRead(LED_STATUS_PIN));
  }
}
