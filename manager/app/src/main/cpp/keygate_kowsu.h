#pragma once

#include <cstdint>

enum KeyGateResult : int {
    KEYGATE_OK = 0,
    KEYGATE_ERR_INVALID_FORMAT = 1,
    KEYGATE_ERR_BAD_SIGNATURE = 2,
    KEYGATE_ERR_HWID_MISMATCH = 3,
    KEYGATE_ERR_EXPIRED = 4,
    KEYGATE_ERR_STORAGE = 5,
    KEYGATE_ERR_APP_MISMATCH = 6,
};

void keygate_compute_hwid(const char *android_id, char *out_hwid, int out_len);
int keygate_init(const char *files_dir, const char *android_id);
int keygate_unlock(const char *files_dir, const char *android_id, const char *key_str);
bool keygate_is_unlocked();
int64_t keygate_get_expiry();
void keygate_clear(const char *files_dir);
