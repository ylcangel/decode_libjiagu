#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

// Base64 标准编码表
static const char base64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Base64 解码映射表（ASCII 字符转 0~63 索引，-1 为非法字符，-2 为填充符 '='）
static const int8_t base64_decode_table[256] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
    15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
    -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
    41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
};

/**
 * Base64 编码
 * @param src     输入数据缓冲区
 * @param src_len 输入数据长度（字节数）
 * @param out_len 输出编码后的字符串长度（不含 '\0'，可传 NULL）
 * @return        动态分配的 Base64 字符串（使用完需调用 free 释放），失败返回 NULL
 */
char *base64_encode(const uint8_t *src, size_t src_len, size_t *out_len) {
    // 每 3 字节编码为 4 字节，向上取整并预留 '\0'
    size_t encoded_len = 4 * ((src_len + 2) / 3);
    char *out = (char *)malloc(encoded_len + 1);
    if (!out) return NULL;

    size_t i = 0, j = 0;
    while (i < src_len) {
        uint32_t octet_a = i < src_len ? src[i++] : 0;
        uint32_t octet_b = i < src_len ? src[i++] : 0;
        uint32_t octet_c = i < src_len ? src[i++] : 0;

        uint32_t triple = (octet_a << 16) | (octet_b << 8) | octet_c;

        out[j++] = base64_table[(triple >> 18) & 0x3F];
        out[j++] = base64_table[(triple >> 12) & 0x3F];
        out[j++] = base64_table[(triple >> 6)  & 0x3F];
        out[j++] = base64_table[triple & 0x3F];
    }

    // 处理末尾填充 '='
    size_t mod = src_len % 3;
    if (mod == 1) {
        out[encoded_len - 2] = '=';
        out[encoded_len - 1] = '=';
    } else if (mod == 2) {
        out[encoded_len - 1] = '=';
    }

    out[encoded_len] = '\0';
    if (out_len) *out_len = encoded_len;
    return out;
}

/**
 * Base64 解码
 * @param src     输入的 Base64 字符串
 * @param src_len 输入字符串长度
 * @param out_len 输出解码后的原始字节长度（可传 NULL）
 * @return        动态分配的解码数据缓冲区（末尾额外补 '\0' 方便当字符串打印，需 free），失败返回 NULL
 */
uint8_t *base64_decode(const char *src, size_t src_len, size_t *out_len) {
    if (src_len % 4 != 0) return NULL; // 标准 Base64 长度必为 4 的倍数

    size_t decoded_len = (src_len / 4) * 3;
    if (src_len > 0 && src[src_len - 1] == '=') decoded_len--;
    if (src_len > 1 && src[src_len - 2] == '=') decoded_len--;

    uint8_t *out = (uint8_t *)malloc(decoded_len + 1);
    if (!out) return NULL;

    size_t i = 0, j = 0;
    while (i < src_len) {
        int8_t v0 = base64_decode_table[(uint8_t)src[i++]];
        int8_t v1 = base64_decode_table[(uint8_t)src[i++]];
        int8_t v2 = base64_decode_table[(uint8_t)src[i++]];
        int8_t v3 = base64_decode_table[(uint8_t)src[i++]];

        // 校验非法字符及 '=' 位置合法性
        if (v0 < 0 || v1 < 0 || v2 == -1 || v3 == -1) {
            free(out);
            return NULL;
        }
        if (v2 == -2 && v3 != -2) {
            free(out);
            return NULL;
        }

        uint32_t triple = ((uint32_t)v0 << 18) |
                          ((uint32_t)v1 << 12) |
                          ((uint32_t)(v2 == -2 ? 0 : v2) << 6) |
                          ((uint32_t)(v3 == -2 ? 0 : v3));

        if (j < decoded_len) out[j++] = (triple >> 16) & 0xFF;
        if (j < decoded_len) out[j++] = (triple >> 8)  & 0xFF;
        if (j < decoded_len) out[j++] = triple & 0xFF;
    }

    out[decoded_len] = '\0';
    if (out_len) *out_len = decoded_len;
    return out;
}

// ==================== 测试示例 ====================
// int main(void) {
//     const char *text = "Hello, Android NDK & C Base64!";
//     size_t enc_len = 0, dec_len = 0;

//     // 编码
//     char *encoded = base64_encode((const uint8_t *)text, strlen(text), &enc_len);
//     if (encoded) {
//         printf("原文: %s\n", text);
//         printf("编码 (%zu 字节): %s\n", enc_len, encoded);

//         // 解码
//         uint8_t *decoded = base64_decode(encoded, enc_len, &dec_len);
//         if (decoded) {
//             printf("解码 (%zu 字节): %s\n", dec_len, (char *)decoded);
//             free(decoded);
//         }
//         free(encoded);
//     }

//     return 0;
// }
