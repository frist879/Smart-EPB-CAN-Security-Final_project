// ============================================================================
// 專案：Smart-EPB 車載動力總成模擬器 (ECU #2 - v3 防卡死自我診斷 + Demo 增強版)
// 原檔名：SmartEPB_ECU2_v2 (內含 v3 防卡死與自我診斷修正)
// 硬體接線：
//   - MCP2515 SPI : CS=P5, SCK=P18, MISO(SO)=P19, MOSI(SI)=P23, INT=P4 (8MHz, 500kbps)
//   - 放於匯流排端點 -> J1 跳線帽「插上」(120 Ω)；VCC 接穩定 5V、與其他板子共地 GND
// 修正重點 (相比 v2)：
//   1. 新增 canReady 閘門與每 2 秒自動重試初始化 (失敗時絕不進入 checkReceive 死循環)
//   2. 新增 rxBudget=20 迴圈上限與 len<=8 檢查，防範 MISO 浮接讀到 0xFF 卡死 loop()
//   3. 新增 TX0x102 連續失敗退避 (CAN 斷線無 ACK 時改 250ms 重試，保持序列埠流暢)
//   4. 狀態列直接顯示 0x10F 收到筆數與 TX OK/FAIL，一眼定位線材或同步問題
//   5. 支援序列埠熱鍵：'1' 強制本地 ON、'0' 強制 OFF、'a' 自動跟隨 0x10F、'r' 重置序號、's' 查狀態
// ============================================================================

#include <Arduino.h>
#include <SPI.h>
#include <mcp_can.h>
#include <stdint.h>
#include <stdbool.h>

#define CAN_CS_PIN      5
#define CAN_SCK_PIN     18
#define CAN_MISO_PIN    19
#define CAN_MOSI_PIN    23
#define CAN_INT_PIN     4
#define LED_STATUS_PIN  2

MCP_CAN CAN0(CAN_CS_PIN);

// --- 共享密鑰與 MAC-lite 認證函式 (必須與 ECU #1 完全一致；ECU #3 無此密鑰) ---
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

// --- 同步與控制狀態 ---
bool     canReady          = false;
byte     lastInitRc        = 0xFF;
uint32_t lastInitRetryMs   = 0;

int32_t  defenseEnabled    = 0;      // 0=無防禦對照組, 1=啟用簽章+序號驗證
int8_t   manualDefMode     = -1;     // -1=跟隨 ECU#1 0x10F, 0=強制 OFF, 1=強制 ON
int32_t  gearDrive         = 0;      // 0=P 檔, 1=D 檔
int32_t  targetThrottle    = 0;      // 0~100%
int32_t  epbLocked         = 1;      // 1=EPB 鎖死, 0=釋放
int32_t  serviceBrakeOn    = 0;      // 1=液壓緊急煞車
float    speedKmh          = 0.0f;   // 物理積分車速 (0.0~100.0 km/h)

// --- 新鮮度序號防重放 ---
bool     hasValidSeqInit   = false;
uint16_t lastValidSeq      = 0;
uint32_t lastValid0x101Ms  = 0;

// --- 證據與診斷計數器 ---
uint32_t rx0x101Cnt        = 0;
uint32_t rx0x10FCnt        = 0;
uint32_t tx0x102OkCnt      = 0;
uint32_t tx0x102FailCnt    = 0;
uint32_t consecTxFail      = 0;
uint32_t spiAnomalyCnt     = 0;
uint32_t dropAuthCnt       = 0;
uint32_t dropReplayCnt     = 0;

uint32_t lastAuthAlertMs   = 0;
uint32_t lastReplayAlertMs = 0;
uint32_t lastSpiWarnMs     = 0;
uint32_t lastStaleWarnMs   = 0;
uint32_t lastDropEventMs   = 0;

bool Powertrain_TryInitMCP2515(void) {
  pinMode(CAN_INT_PIN, INPUT);
  SPI.begin(CAN_SCK_PIN, CAN_MISO_PIN, CAN_MOSI_PIN, CAN_CS_PIN);

  for (int attempt = 1; attempt <= 2; attempt++) {
    lastInitRc = CAN0.begin(MCP_ANY, CAN_500KBPS, MCP_8MHZ);
    if (lastInitRc == CAN_OK) {
      CAN0.setMode(MCP_NORMAL);
      canReady = true;
      Serial.println("[ECU#2-HW] MCP2515 初始化成功 (500 kbps, 8MHz, NORMAL, v3 防卡死版)");
      return true;
    }
    delay(80);
  }
  canReady = false;
  Serial.printf("[ECU#2-HW] ERROR: MCP2515 初始化失敗 (rc=%u)！請檢查 SPI(P5/P18/P19/P23)、5V 供電與 GND。\n",
                (unsigned int)lastInitRc);
  return false;
}

void Powertrain_PrintStatus(uint32_t now) {
  if (!canReady) {
    Serial.printf("[ECU#2-DIAG] MCP2515 未就緒 (rc=%u)，主程式運作中但暫停 CAN 收發，每 2 秒自動重試...\n",
                  (unsigned int)lastInitRc);
    return;
  }

  const char *modeSrc = (manualDefMode == -1) ? "AUTO" : "MAN";
  Serial.printf(
    "[ECU#2-STATUS] DEF=%s(%s,0x10F=%lu) | RX(0x101)=%lu | Thr=%ld%% Brk=%ld EPB=%ld | Speed=%.1f km/h | DropAuth=%lu DropReplay=%lu | LastSeq=%u | TX0x102(OK=%lu,FAIL=%lu)\n",
    defenseEnabled ? "ON" : "OFF",
    modeSrc,
    (unsigned long)rx0x10FCnt,
    (unsigned long)rx0x101Cnt,
    (long)targetThrottle,
    (long)serviceBrakeOn,
    (long)epbLocked,
    speedKmh,
    (unsigned long)dropAuthCnt,
    (unsigned long)dropReplayCnt,
    lastValidSeq,
    (unsigned long)tx0x102OkCnt,
    (unsigned long)tx0x102FailCnt
  );

  if (rx0x101Cnt == 0) {
    Serial.println("[ECU#2-HINT] 目前尚未收到 0x101：確認 ECU#1 已插電，並檢查 CAN_H / CAN_L / GND 共地與 J1 跳線帽。");
  } else if (consecTxFail >= 5U) {
    Serial.println("[ECU#2-HINT] 0x102 連續發送失敗 (無 ACK)：請檢查匯流排另一端節點是否通電且連線正常。");
  }

  if (defenseEnabled == 1 && hasValidSeqInit && dropReplayCnt > 0 &&
      (now - lastValid0x101Ms > 2500U) && (now - lastStaleWarnMs > 3000U)) {
    lastStaleWarnMs = now;
    Serial.println("[ECU#2-HINT] 已超過 2.5 秒未收到遞增序號 0x101；若剛單獨重置 ECU#1，請在這裡輸入 'r' 重新對齊序號。");
  }
}

void Powertrain_PollSerial(uint32_t now) {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r' || c == '\n' || c == ' ') continue;

    if (c == 'r' || c == 'R') {
      hasValidSeqInit = false;
      lastValidSeq = 0;
      dropAuthCnt = 0;
      dropReplayCnt = 0;
      spiAnomalyCnt = 0;
      Serial.println("[ECU#2-SYNC] 已清除序號基準與攔截計數，等待下一筆合法簽章 0x101 重新對齊。");
    } else if (c == '1') {
      manualDefMode = 1;
      defenseEnabled = 1;
      Serial.println("[ECU#2-MANUAL] 已強制鎖定本地 DEF=ON (忽略 0x10F)；輸入 'a' 可恢復自動跟隨 ECU#1。");
    } else if (c == '0') {
      manualDefMode = 0;
      defenseEnabled = 0;
      Serial.println("[ECU#2-MANUAL] 已強制鎖定本地 DEF=OFF (無防禦對照組)；輸入 'a' 可恢復自動跟隨 ECU#1。");
    } else if (c == 'a' || c == 'A') {
      manualDefMode = -1;
      Serial.println("[ECU#2-MANUAL] 已恢復跟隨 ECU#1 的 0x10F 同步防禦開關。");
    } else if (c == 's' || c == 'S') {
      Powertrain_PrintStatus(now);
    }
  }
}

void Powertrain_PollCAN(uint32_t now) {
  if (!canReady) return;

  // 防卡死關鍵：每輪 loop() 最多讀取 20 筆，防止 SPI 讀到 0xFF 造成無限迴圈
  uint8_t rxBudget = 0;
  uint32_t badLenThisPass = 0;

  while (rxBudget < 20 && CAN0.checkReceive() == CAN_MSGAVAIL) {
    rxBudget++;
    unsigned long rxId = 0;
    byte len = 0;
    byte rxData[8] = {0};
    CAN0.readMsgBuf(&rxId, &len, rxData);

    // 防止 SPI 異常讀回長度 > 8 造成記憶體越界或假封包
    if (len == 0 || len > 8) {
      spiAnomalyCnt++;
      badLenThisPass++;
      continue;
    }

    rxId &= 0x7FFUL;

    // 1. 接收 ECU #1 的 A/B 測試模式同步訊框 0x10F
    if (rxId == 0x10F && len >= 1) {
      rx0x10FCnt++;
      if (manualDefMode == -1) {
        int32_t newDef = (rxData[0] != 0) ? 1 : 0;
        if (newDef != defenseEnabled) {
          defenseEnabled = newDef;
          Serial.printf("[ECU#2-SYNC] 收到 0x10F -> 防禦開關切換為：%s\n",
                        defenseEnabled ? "ON (啟用 MAC 簽章 + 序號防重放)" : "OFF (無防禦對照組)");
        }
      }
      continue;
    }

    // 2. 接收動力控制訊框 0x101 (可能來自真 ECU #1 或假 ECU #3)
    if (rxId == 0x101 && len >= 8) {
      rx0x101Cnt++;

      uint16_t rxSeq  = ((uint16_t)rxData[4] << 8) | rxData[5];
      uint16_t rxTag  = ((uint16_t)rxData[6] << 8) | rxData[7];
      uint16_t expTag = calcAuthTag(rxData);
      bool     tagOk  = (rxTag == expTag);

      if (defenseEnabled == 1) {
        // 關卡 1：認證碼 MAC-lite 檢驗 (擋下 ECU #3 假簽章 0xDEAD)
        if (!tagOk) {
          dropAuthCnt++;
          lastDropEventMs = now;
          if (now - lastAuthAlertMs >= 250U) {
            lastAuthAlertMs = now;
            Serial.printf("[ECU#2-SEC] 丟棄假冒 0x101！簽章錯誤 (rx=0x%04X, exp=0x%04X, Thr=%u%%, Seq=%u, DropAuth=%lu)\n",
                          rxTag, expTag, rxData[1], rxSeq, (unsigned long)dropAuthCnt);
          }
          continue;
        }

        // 關卡 2：單調遞增序號檢驗 (擋下 ECU #3 側錄重放的舊合法 0x101，支援 16-bit 繞回)
        if (hasValidSeqInit && ((int16_t)(rxSeq - lastValidSeq) <= 0)) {
          dropReplayCnt++;
          lastDropEventMs = now;
          if (now - lastReplayAlertMs >= 250U) {
            lastReplayAlertMs = now;
            Serial.printf("[ECU#2-SEC] 丟棄重放 0x101！序號過期 (rxSeq=%u, lastValid=%u, Thr=%u%%, DropReplay=%lu)\n",
                          rxSeq, lastValidSeq, rxData[1], (unsigned long)dropReplayCnt);
          }
          continue;
        }

        // 通過雙重驗證，推進合法序號基準
        lastValidSeq = rxSeq;
        hasValidSeqInit = true;
        lastValid0x101Ms = now;
      } else {
        // DEF=OFF 對照組：不丟棄封包 (重現覆寫暴衝)，但靜默追蹤真簽章序號避免切換 ON 時失步
        if (tagOk && (!hasValidSeqInit || (int16_t)(rxSeq - lastValidSeq) > 0)) {
          lastValidSeq = rxSeq;
          hasValidSeqInit = true;
          lastValid0x101Ms = now;
        }
      }

      // 套用控制指令到動力總成
      gearDrive      = (rxData[0] != 0) ? 1 : 0;
      targetThrottle = (rxData[1] <= 100) ? (int32_t)rxData[1] : 100;
      epbLocked      = (rxData[2] != 0) ? 1 : 0;
      serviceBrakeOn = (rxData[3] != 0) ? 1 : 0;
    }
  }

  if ((rxBudget >= 20 || badLenThisPass > 0) && (now - lastSpiWarnMs >= 2000U)) {
    lastSpiWarnMs = now;
    Serial.printf("[ECU#2-WARN] 偵測 SPI 接收異常/飽和 (budget=%u, badLen=%lu, 累計異常=%lu)，請檢查 P19(MISO)/CS/供電！\n",
                  (unsigned int)rxBudget, (unsigned long)badLenThisPass, (unsigned long)spiAnomalyCnt);
  }
}

// 50 ms 週期物理慣性積分 (35% 油門平衡於 56 km/h；100% 衝向 100 km/h)
void Powertrain_StepPhysics(void) {
  if (epbLocked == 1) {
    speedKmh -= 0.65f;
  } else if (serviceBrakeOn == 1) {
    speedKmh -= 0.90f;
  } else if (gearDrive == 0) {
    speedKmh -= 0.35f;
  } else {
    float targetSpeed = (float)targetThrottle * 1.6f;
    if (targetSpeed > 100.0f) targetSpeed = 100.0f;

    float delta = (targetSpeed - speedKmh) * 0.06f;
    if (delta >  0.80f) delta =  0.80f;
    if (delta < -0.90f) delta = -0.90f;
    speedKmh += delta;
  }

  if (speedKmh < 0.0f)   speedKmh = 0.0f;
  if (speedKmh > 100.0f) speedKmh = 100.0f;
  if (targetThrottle == 0 && speedKmh < 0.2f) speedKmh = 0.0f;
}

void Powertrain_SendSpeed0x102(void) {
  if (!canReady) return;

  uint8_t  speedInt = (uint8_t)(speedKmh + 0.5f);
  uint16_t speedX10 = (uint16_t)(speedKmh * 10.0f + 0.5f);

  uint8_t txData[8] = {0};
  txData[0] = speedInt;                        // ECU #1 讀取 Byte 0 當車速 (km/h)
  txData[1] = (uint8_t)targetThrottle;
  txData[2] = (uint8_t)epbLocked;
  txData[3] = (uint8_t)serviceBrakeOn;
  txData[4] = (uint8_t)(speedX10 >> 8);
  txData[5] = (uint8_t)(speedX10 & 0xFF);
  txData[6] = (uint8_t)(defenseEnabled ? 1 : 0);
  txData[7] = (uint8_t)((dropAuthCnt > 0 || dropReplayCnt > 0) ? 1 : 0);

  if (CAN0.sendMsgBuf(0x102, 0, 8, txData) == CAN_OK) {
    tx0x102OkCnt++;
    consecTxFail = 0;
  } else {
    tx0x102FailCnt++;
    consecTxFail++;
  }
}

void setup() {
  pinMode(LED_STATUS_PIN, OUTPUT);
  Serial.begin(115200);
  delay(800);  // 留時間給 USB 序列埠視窗穩定連線，避免漏掉開機訊息

  Serial.println();
  Serial.println("====================================================================");
  Serial.println("[ECU#2-BOOT] Smart-EPB 純動力總成 v3 啟動 (防卡死自我診斷 + Demo 版)");
  Serial.println("[ECU#2-HELP] 'r'=重置序號 | '1'=強制ON | '0'=強制OFF | 'a'=跟隨0x10F | 's'=狀態");
  Serial.println("====================================================================");

  Powertrain_TryInitMCP2515();
  lastInitRetryMs = millis();
}

void loop() {
  static uint32_t lastPhysMs = 0, lastTxMs = 0, lastLogMs = 0, lastLedMs = 0;
  static bool printedFirstStatus = false;
  uint32_t now = millis();

  Powertrain_PollSerial(now);

  // 若 MCP2515 尚未就緒，每 2 秒自動重試一次 (不阻斷狀態印出)
  if (!canReady && (now - lastInitRetryMs >= 2000U)) {
    lastInitRetryMs = now;
    Powertrain_TryInitMCP2515();
  }

  Powertrain_PollCAN(now);

  if (now - lastPhysMs >= 50U) {
    lastPhysMs = now;
    Powertrain_StepPhysics();
  }

  // 若連續發送失敗 >= 5 次 (例：單板測試或 CAN 斷線無 ACK)，降速為 250ms 避免塞住 loop()
  uint32_t txPeriod = (consecTxFail >= 5U) ? 250U : 20U;
  if (canReady && (now - lastTxMs >= txPeriod)) {
    lastTxMs = now;
    Powertrain_SendSpeed0x102();
  }

  if (!printedFirstStatus || (now - lastLogMs >= 1000U)) {
    printedFirstStatus = true;
    lastLogMs = now;
    Powertrain_PrintStatus(now);
  }

  // 藍燈心跳：未就緒快閃 150ms、攔截攻擊閃 100ms、正常運作閃 500ms
  uint32_t ledPeriod = !canReady ? 150U : ((now - lastDropEventMs < 1000U) ? 100U : 500U);
  if (now - lastLedMs >= ledPeriod) {
    lastLedMs = now;
    digitalWrite(LED_STATUS_PIN, !digitalRead(LED_STATUS_PIN));
  }
}
