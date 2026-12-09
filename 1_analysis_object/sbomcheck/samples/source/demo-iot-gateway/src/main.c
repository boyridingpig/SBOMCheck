/* demo-iot-gateway: reads one sensor value and prints it as JSON. Sample input for sbomcheck. */
#include <stdio.h>

#include <cjson/cJSON.h>
#include <openssl/opensslv.h>

int main(void)
{
    cJSON *reading = cJSON_CreateObject();
    cJSON_AddStringToObject(reading, "sensor", "temperature");
    cJSON_AddNumberToObject(reading, "celsius", 21.5);
    cJSON_AddStringToObject(reading, "tls", OPENSSL_VERSION_TEXT);

    char *text = cJSON_PrintUnformatted(reading);
    puts(text);

    cJSON_free(text);
    cJSON_Delete(reading);
    return 0;
}
