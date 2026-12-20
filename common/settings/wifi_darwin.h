#include <CoreFoundation/CoreFoundation.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
	bool not_associated;
	uint8_t ssid_length;
	char ssid[32];
	char bssid[18];
} box_wifi_association;

void *box_wifi_open(void);
CFDataRef box_wifi_read(void *client);
bool box_wifi_invalidated(void *client);
bool box_wifi_watch(void *client, uintptr_t handle);
bool box_wifi_close(void *client);
