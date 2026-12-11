#include <ESP8266WiFi.h>
#include <time.h>
#include <bearssl/bearssl.h>
#include "device_credentials.h"
#include "app_credentials.h"
#include "AppCrypto.h"
#include "network_config.h"

const uint16_t SERVER_PORT = 8080;
const char* DEVICE_NAME = "ESP8266";

BearSSL::WiFiClientSecure client;
BearSSL::X509List trustAnchors(CA_CERT_PEM);
BearSSL::X509List clientCertificate(DEVICE_CERT_PEM);
BearSSL::PrivateKey clientPrivateKey(DEVICE_PRIVATE_KEY_PEM);
BearSSL::X509List peerEcdhCertificate(PEER_ECDH_CERT_PEM);
BearSSL::PrivateKey ecdhPrivateKey(ECDH_PRIVATE_KEY_PEM);
unsigned long lastConnectAttempt = 0;
unsigned long lastWiFiAttempt = 0;
unsigned long wifiConnectedAt = 0;
bool authenticated = false;
bool wifiStarted = false;
bool timeConfigured = false;
bool timeWarningPrinted = false;
static br_x509_decoder_context peerDecoder;
static uint8_t ecdhPoint[65];
static uint8_t ecdhShared[32];

static bool initAppEncryption() {
  const br_ec_private_key *ownKey = ecdhPrivateKey.getEC();
  const br_x509_certificate *certs = peerEcdhCertificate.getX509Certs();
  if (!ownKey || !certs || peerEcdhCertificate.getCount() != 1 ||
      ownKey->curve != BR_EC_secp256r1) return false;

  br_x509_decoder_init(&peerDecoder, nullptr, nullptr, nullptr, nullptr);
  br_x509_decoder_push(&peerDecoder, certs[0].data, certs[0].data_len);
  br_x509_pkey *peerKey = br_x509_decoder_get_pkey(&peerDecoder);
  if (!peerKey || peerKey->key_type != BR_KEYTYPE_EC ||
      peerKey->key.ec.curve != BR_EC_secp256r1 || peerKey->key.ec.qlen != 65) return false;

  const br_ec_impl *ec = br_ec_get_default();
  if (!ec || !(ec->supported_curves & ((uint32_t)1 << BR_EC_secp256r1))) return false;
  memcpy(ecdhPoint, peerKey->key.ec.q, sizeof(ecdhPoint));
  if (!ec->mul(ecdhPoint, sizeof(ecdhPoint), ownKey->x, ownKey->xlen, ownKey->curve) || ecdhPoint[0] != 0x04) {
    memset(ecdhPoint, 0, sizeof(ecdhPoint));
    return false;
  }
  memcpy(ecdhShared, ecdhPoint + 1, sizeof(ecdhShared));
  bool ok = AppCrypto::deriveDirectionalKeys(ecdhShared, false);
  memset(ecdhShared, 0, sizeof(ecdhShared));
  memset(ecdhPoint, 0, sizeof(ecdhPoint));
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
  client.setTrustAnchors(&trustAnchors);
  client.setX509Time(time(nullptr));
  client.setClientECCert(&clientCertificate, &clientPrivateKey,
                         BR_KEYTYPE_SIGN, BR_KEYTYPE_EC);
  client.setTimeout(15000);
  Serial.println("[TLS] Connecting with ESP8266 certificate...");
  if (!client.connect(ESP_RELAY_HOST, SERVER_PORT)) {
    char error[160] = {0};
    client.getLastSSLError(error, sizeof(error));
    Serial.print("[TLS] Certificate-authenticated connection failed: ");
    Serial.println(error);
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
  RNG.begin("ESP8266 app encryption");
  AppCrypto::setRole(false);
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
        Serial.print("[Sent to ESP32] "); Serial.println(line);
      } else Serial.println("[APP-CRYPTO] Could not encrypt message (maximum 120 bytes)");
    }
  }
}
