#pragma once

#include <Crypto.h>
#include <SHA256.h>
#include <HKDF.h>
#include <RNG.h>
#include <GCM.h>
#include <AES.h>
#include <string.h>

namespace AppCrypto {
static const size_t KEY_LEN = 32;
static const size_t NONCE_LEN = 12;
static const size_t TAG_LEN = 16;
static const size_t MAX_PLAINTEXT = 120;
static uint8_t txKey[KEY_LEN];
static uint8_t rxKey[KEY_LEN];
static uint64_t txSequence = 0;
static uint64_t rxSequence = 0;
static bool keysReady = false;
static const char *localName = nullptr;
static const char *peerName = nullptr;
static const char hexDigits[] = "0123456789ABCDEF";

static String toHex(const uint8_t *data, size_t len) {
  String out;
  out.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out += hexDigits[data[i] >> 4];
    out += hexDigits[data[i] & 0x0F];
  }
  return out;
}

static int fromHexChar(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

static bool fromHex(const String &s, uint8_t *out, size_t len) {
  if (s.length() != len * 2) return false;
  for (size_t i = 0; i < len; ++i) {
    int hi = fromHexChar(s[i * 2]);
    int lo = fromHexChar(s[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}

static String seqHex(uint64_t seq) {
  char out[17];
  for (int i = 15; i >= 0; --i) { out[i] = hexDigits[seq & 15]; seq >>= 4; }
  out[16] = '\0';
  return String(out);
}

static bool parseSeq(const String &s, uint64_t &seq) {
  if (s.length() != 16) return false;
  seq = 0;
  for (size_t i = 0; i < 16; ++i) {
    int v = fromHexChar(s[i]);
    if (v < 0) return false;
    seq = (seq << 4) | (uint64_t)v;
  }
  return true;
}

static void setRole(bool isEsp32) {
  localName = isEsp32 ? "ESP32" : "ESP8266";
  peerName = isEsp32 ? "ESP8266" : "ESP32";
}

static bool deriveDirectionalKeys(const uint8_t shared[32], bool isEsp32) {
  static const uint8_t salt[] = "ESP-APP-ECDH-AES256GCM-v1";
  static const char info[] = "ESP32-to-ESP8266 then ESP8266-to-ESP32";
  uint8_t material[64];
  HKDF<SHA256> hkdf;
  hkdf.setKey(shared, KEY_LEN, salt, sizeof(salt) - 1);
  hkdf.extract(material, sizeof(material), info, sizeof(info) - 1);
  if (isEsp32) {
    memcpy(txKey, material, KEY_LEN);
    memcpy(rxKey, material + KEY_LEN, KEY_LEN);
  } else {
    memcpy(rxKey, material, KEY_LEN);
    memcpy(txKey, material + KEY_LEN, KEY_LEN);
  }
  memset(material, 0, sizeof(material));
  hkdf.clear();
  keysReady = true;
  return true;
}

static bool splitFrame(const String &line, String fields[7]) {
  size_t begin = 0;
  for (size_t i = 0; i < 7; ++i) {
    int separator = line.indexOf('|', begin);
    if (i == 6) {
      if (separator >= 0) return false;
      fields[i] = line.substring(begin);
      return fields[i].length() > 0;
    }
    if (separator < 0) return false;
    fields[i] = line.substring(begin, separator);
    begin = (size_t)separator + 1;
  }
  return false;
}

static bool encryptLine(const String &plain, String &frame) {
  if (!keysReady || plain.length() == 0 || plain.length() > MAX_PLAINTEXT ||
      txSequence == UINT64_MAX) return false;
  uint64_t seq = ++txSequence;
  uint8_t nonce[NONCE_LEN], cipher[MAX_PLAINTEXT], tag[TAG_LEN];
  RNG.rand(nonce, sizeof(nonce));
  String sequence = seqHex(seq);
  String aad = String("APP1|") + localName + "|" + peerName + "|" + sequence;
  GCM<AES256> gcm;
  if (!gcm.setKey(txKey, KEY_LEN) || !gcm.setIV(nonce, sizeof(nonce))) return false;
  gcm.addAuthData(aad.c_str(), aad.length());
  gcm.encrypt(cipher, (const uint8_t *)plain.c_str(), plain.length());
  gcm.computeTag(tag, sizeof(tag));
  frame = String("ENC1|") + localName + "|" + peerName + "|" + sequence + "|" +
          toHex(nonce, sizeof(nonce)) + "|" + toHex(cipher, plain.length()) + "|" +
          toHex(tag, sizeof(tag));
  gcm.clear();
  memset(cipher, 0, sizeof(cipher));
  memset(tag, 0, sizeof(tag));
  return true;
}

static bool decryptLine(const String &line) {
  if (!keysReady) return false;
  String f[7]; uint64_t seq;
  if (!splitFrame(line, f) || f[0] != "ENC1" || f[1] != peerName ||
      f[2] != localName || !parseSeq(f[3], seq) || seq != rxSequence + 1 ||
      f[4].length() != NONCE_LEN * 2 || f[5].length() == 0 ||
      f[5].length() > MAX_PLAINTEXT * 2 || (f[5].length() & 1) ||
      f[6].length() != TAG_LEN * 2) return false;
  size_t cipherLen = f[5].length() / 2;
  uint8_t nonce[NONCE_LEN], cipher[MAX_PLAINTEXT], tag[TAG_LEN], plain[MAX_PLAINTEXT];
  if (!fromHex(f[4], nonce, sizeof(nonce)) || !fromHex(f[5], cipher, cipherLen) ||
      !fromHex(f[6], tag, sizeof(tag))) return false;
  String aad = String("APP1|") + f[1] + "|" + f[2] + "|" + f[3];
  GCM<AES256> gcm;
  if (!gcm.setKey(rxKey, KEY_LEN) || !gcm.setIV(nonce, sizeof(nonce))) return false;
  gcm.addAuthData(aad.c_str(), aad.length());
  gcm.decrypt(plain, cipher, cipherLen);
  bool valid = gcm.checkTag(tag, sizeof(tag));
  gcm.clear();
  memset(cipher, 0, sizeof(cipher));
  if (!valid) { memset(plain, 0, sizeof(plain)); return false; }
  rxSequence = seq;
  Serial.print("[Decrypted from "); Serial.print(peerName); Serial.print("] ");
  Serial.write(plain, cipherLen); Serial.println();
  memset(plain, 0, sizeof(plain));
  return true;
}
} // namespace AppCrypto
