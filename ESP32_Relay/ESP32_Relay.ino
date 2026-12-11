#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <time.h>
#include <esp_system.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include "device_credentials.h"
#include "app_credentials.h"
#include "AppCrypto.h"
#include "network_config.h"

static const uint16_t SERVER_PORT = 8080;
static const char *DEVICE_NAME = "ESP32";

WiFiClientSecure client;
unsigned long lastConnectAttempt = 0;
unsigned long lastWiFiAttempt = 0;
unsigned long wifiConnectedAt = 0;
bool authenticated = false;
bool wifiStarted = false;
bool timeConfigured = false;
bool timeWarningPrinted = false;

static int hardwareRandom(void *, unsigned char *output, size_t length) {
  esp_fill_random(output, length);
  return 0;
}

static bool initAppEncryption() {
  mbedtls_pk_context ownKey;
  mbedtls_x509_crt peerCertificate;
  mbedtls_ecp_group group;
  mbedtls_mpi shared;
  mbedtls_pk_init(&ownKey);
  mbedtls_x509_crt_init(&peerCertificate);
  mbedtls_ecp_group_init(&group);
  mbedtls_mpi_init(&shared);

  int rc = mbedtls_pk_parse_key(
      &ownKey, (const unsigned char *)ECDH_PRIVATE_KEY_PEM,
      strlen(ECDH_PRIVATE_KEY_PEM) + 1, nullptr, 0, hardwareRandom, nullptr);
  if (rc == 0) {
    rc = mbedtls_x509_crt_parse(
        &peerCertificate, (const unsigned char *)PEER_ECDH_CERT_PEM,
        strlen(PEER_ECDH_CERT_PEM) + 1);
  }

  bool ok = false;
  if (rc == 0 && mbedtls_pk_can_do(&ownKey, MBEDTLS_PK_ECKEY) &&
      mbedtls_pk_can_do(&peerCertificate.pk, MBEDTLS_PK_ECKEY)) {
    const mbedtls_ecp_keypair *ownEc = mbedtls_pk_ec(ownKey);
    const mbedtls_ecp_keypair *peerEc = mbedtls_pk_ec(peerCertificate.pk);
    if (ownEc && peerEc && ownEc->MBEDTLS_PRIVATE(grp).id == MBEDTLS_ECP_DP_SECP256R1 &&
        peerEc->MBEDTLS_PRIVATE(grp).id == MBEDTLS_ECP_DP_SECP256R1 &&
        mbedtls_ecp_group_copy(&group, &ownEc->MBEDTLS_PRIVATE(grp)) == 0 &&
        mbedtls_ecdh_compute_shared(&group, &shared, &peerEc->MBEDTLS_PRIVATE(Q),
                                    &ownEc->MBEDTLS_PRIVATE(d),
                                    hardwareRandom, nullptr) == 0) {
      unsigned char sharedBytes[32];
      if (mbedtls_mpi_write_binary(&shared, sharedBytes, sizeof(sharedBytes)) == 0) {
        ok = AppCrypto::deriveDirectionalKeys(sharedBytes, true);
        memset(sharedBytes, 0, sizeof(sharedBytes));
      }
    }
  }

  mbedtls_mpi_free(&shared);
  mbedtls_ecp_group_free(&group);
  mbedtls_x509_crt_free(&peerCertificate);
  mbedtls_pk_free(&ownKey);
  return ok;
}

static void startWiFi() {
  WiFi.mode(WIFI_STA);
  WiFi.persistent(false);
  WiFi.setAutoReconnect(true);
  WiFi.begin(ESP_WIFI_SSID, ESP_WIFI_PASSWORD);
  lastWiFiAttempt = millis();
  wifiStarted = true;
  Serial.println("[WiFi] Connecting");
}

static bool connectSecureRelay() {
  lastConnectAttempt = millis();
  client.stop();
  client.setCACert(CA_CERT_PEM);
  client.setCertificate(DEVICE_CERT_PEM);
  client.setPrivateKey(DEVICE_PRIVATE_KEY_PEM);
  client.setTimeout(15000);
  Serial.println("[TLS] Connecting with ESP32 certificate...");
  if (!client.connect(ESP_RELAY_HOST, SERVER_PORT)) {
    Serial.println("[TLS] Certificate-authenticated connection failed");
    return false;
  }
  client.println(DEVICE_NAME);
  authenticated = true;
  Serial.println("[TLS] Mutual certificate authentication succeeded");
  return true;
}

void setup() {
  Serial.begin(115200);
  delay(500);
  RNG.begin("ESP32 app encryption");
  AppCrypto::setRole(true);
  if (!initAppEncryption()) {
    Serial.println("[APP-CRYPTO] ECDH key setup failed");
    while (true) delay(1000);
  }
  startWiFi();
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    if (authenticated) { authenticated = false; client.stop(); }
    if (wifiConnectedAt) {
      wifiConnectedAt = 0;
      timeConfigured = false;
      timeWarningPrinted = false;
    }
    if (!wifiStarted || millis() - lastWiFiAttempt >= 10000) {
      if (wifiStarted) WiFi.disconnect();
      startWiFi();
    }
    return;
  }
  if (!wifiConnectedAt) {
    wifiConnectedAt = millis();
    Serial.print("[WiFi] IP: "); Serial.println(WiFi.localIP());
    configTime(0, 0, "pool.ntp.org", "time.nist.gov");
    timeConfigured = true;
  }
  if (timeConfigured && time(nullptr) < 1764330000 &&
      millis() - wifiConnectedAt < 30000) return;
  if (timeConfigured && time(nullptr) < 1764330000 && !timeWarningPrinted) {
    Serial.println("[Time] NTP unavailable; TLS certificate date validation may fail");
    timeWarningPrinted = true;
  }
  if (!client.connected()) {
    authenticated = false;
    if (millis() - lastConnectAttempt >= 3000) connectSecureRelay();
    return;
  }
  if (!authenticated) return;
  while (client.available()) {
    String line = client.readStringUntil('\n'); line.trim();
    if (line.length() && !AppCrypto::decryptLine(line))
      Serial.println("[APP-CRYPTO] Rejected invalid, replayed, or unauthenticated frame");
  }
  if (Serial.available()) {
    String line = Serial.readStringUntil('\n'); line.trim();
    if (line.length()) {
      String frame;
      if (AppCrypto::encryptLine(line, frame)) {
        client.println(frame);
        Serial.print("[Sent to ESP8266] "); Serial.println(line);
      } else Serial.println("[APP-CRYPTO] Could not encrypt message (maximum 120 bytes)");
    }
  }
}
