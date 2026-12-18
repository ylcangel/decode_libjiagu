// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

/**
 * @file decrypt_jiagu.h
 * @author AngelToms https://github.com/ylcangel
 * @brief decode libjia so
 * @version 0.1
 * @date 2026-11-25
 * 
 * @copyright Copyright (c) 2026
 * 
 */
#ifndef DECRYPT_JIAGU_H_
#define DECRYPT_JIAGU_H_

#include <stdint.h>
#include <string.h>
#include <stddef.h>
#include <stdio.h>
#include <ctype.h>

extern "C" uint8_t *read_whole_file(const char *filename);

/* SM4 S-box */
static const uint8_t SM4_SBOX[256] = {
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7,
    0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3,
    0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a,
    0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95,
    0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba,
    0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b,
    0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2,
    0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52,
    0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5,
    0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55,
    0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60,
    0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f,
    0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f,
    0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd,
    0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e,
    0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20,
    0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48};

/* SM4 FK */
static const uint32_t SM4_FK[4] = {
    0xa3b1bac6,
    0x56aa3350,
    0x677d9197,
    0xb27022dc};

/* SM4 CK */
static const uint32_t SM4_CK[32] = {
    0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
    0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
    0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
    0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
    0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
    0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
    0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
    0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279};

static uint32_t rol32(uint32_t x, unsigned int n)
{
    return (x << n) | (x >> (32 - n));
}

static uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t x)
{
    p[0] = (uint8_t)(x >> 24);
    p[1] = (uint8_t)(x >> 16);
    p[2] = (uint8_t)(x >> 8);
    p[3] = (uint8_t)x;
}

static uint32_t sm4_tau(uint32_t x)
{
    return ((uint32_t)SM4_SBOX[(x >> 24) & 0xff] << 24) |
           ((uint32_t)SM4_SBOX[(x >> 16) & 0xff] << 16) |
           ((uint32_t)SM4_SBOX[(x >> 8) & 0xff] << 8) |
           ((uint32_t)SM4_SBOX[x & 0xff]);
}

/* Encryption round transform:
 * T(x) = tau(x) ^ rol(tau(x),2) ^ rol(tau(x),10)
 *                 ^ rol(tau(x),18) ^ rol(tau(x),24)
 */
static uint32_t sm4_round_transform(uint32_t x)
{
    uint32_t b = sm4_tau(x);

    return b ^
           rol32(b, 2) ^
           rol32(b, 10) ^
           rol32(b, 18) ^
           rol32(b, 24);
}

/* Key schedule transform:
 * T'(x) = tau(x) ^ rol(tau(x),13) ^ rol(tau(x),23)
 */
static uint32_t sm4_key_transform(uint32_t x)
{
    uint32_t b = sm4_tau(x);

    return b ^
           rol32(b, 13) ^
           rol32(b, 23);
}

extern "C" void sm4_setkey(uint32_t rk[32], const uint8_t key[16]);
extern "C" void sm4_encrypt_block(
    const uint8_t input[16],
    uint8_t output[16],
    const uint32_t rk[32]);
// 也不能完全算sm4， 它利用了sm4，但对解密后的数据又做了一些处理
extern "C" int32_t sm4_decode(
    uint8_t *sm4_iv,
    uint8_t *encode_data,
    uint8_t *decode_data,
    uint32_t data_len,
    void *key);

extern "C" void hexdump(const unsigned char *buf, unsigned int len);

// 进入sub_d330是 R0 = decrypt_struct*
typedef struct decrypt_struct
{
    // 起初只有三个函数指针，后续会填充第四个f3b8+base见下面，还会在后面填充很多
    void *(*funcs);
    uint8_t *endata;           // 待解密so原始数据，文件偏移0x24460
    uint32_t endata_len;       // 待解密so数据长度：0x93b49
    uint32_t uncompressedAddr; // 解压完成后地址
    uint32_t unCompressLen;    // 解压后长度
    // 真正的key从这里产生;文件位置为0xB7FA9;
    uint8_t *key_data;
    uint32_t key_data_len; // 大小为0x426
} DecryptStruct;

#define INPUT_OFFSET 0x36
#define KEY_LENGTH 0x0A
#define INPUT_LENGTH (KEY_LENGTH * 8)

#define KEYDATA_OFFSET 0xB7FA9
#define KEYDATA_LENGTH 0x426

// 解析一个伪BMP位图文件获取key
extern "C" void generate_key(
    const uint8_t *input,
    uint8_t *output,
    size_t output_len);

// 修复libjiagu.so section， 010editor完全没问题
// ida也能正常识别导入导出表和符号正确地址
// 修复libjiagu.so的section
// 纯手动修复，不具备参考性，但方便分析
// 核心思想是：胡乱构造，除能确定的节，其他节你胡乱编；但必须覆盖所有内存
// （节必须覆盖所有段覆盖的内存）
extern "C" void recover_out_so_section(const char* file, const char* nfile);
// 进入JNI_OnLoad后第一次的解密
// 解密一段数据，包含下一步跳转的函数地址，隐藏函数调用关系
extern "C" int first_decode(const char* file, const char* pkgname);

// 对jiagu so处理的入口
// 先后经过：
// 提取密钥：这一步以后在说;TODO;
// 解密：rc4变种
// 解压：zlib, 这里使用miniz
// 解密：so 文件四个部分(phdr, relplt, reldyn, dynamic)
// 回填回文件
// 科学的修复section
// @param file: 原so文件
// @param ofile: 输出文件
// @param start: jiagu so在文件中的起始偏移， demo样本偏移：0x24460,
// @param len: jiagu so长度， demo样本长度：0x93b49
extern "C" int decode_so(const char *file, const char *ofile, uint32_t start, uint32_t len);
// 解密：rc4变种
extern "C" void custom_rc4(
    const uint8_t *key,
    size_t key_len,
    uint8_t *data,
    size_t data_len);
// 解压, 直接使用zlib uncompress
// int ZEXPORT uncompress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen);
typedef struct
{
    uint8_t *phdr;
    uint32_t phdr_size;
    uint8_t *relplt;
    uint32_t relplt_size;
    uint8_t *reldyn;
    uint32_t reldyn_size;
    uint8_t *dynamic;
    uint32_t dynamic_size;
    uint32_t rel_elf_off;
} SoSection;

// 修复so文件，解析回填so各个部分
extern "C" int xor_so_section(uint8_t *uncompress_so, SoSection *so_section);
extern "C" void xor_data(uint8_t xor_key, uint8_t *data, uint32_t len);
// xor解密：so 文件四个部分
// +----------------------+
// | v_xor (1 bytes)      |
// +----------------------+----------------------+
// | size (4 bytes)       | encrypted data       |
// +----------------------+----------------------+
// | size (4 bytes)       | encrypted data       |
// +----------------------+----------------------+
// | size (4 bytes)       | encrypted data       |
// +----------------------+----------------------+
// | size (4 bytes)       | encrypted data       |
// +----------------------+----------------------+
// | real elf_data  maigc |                      |
// | size (4 bytes) 0000  |                      |
// +----------------------+----------------------+
// sub_dfc0:是源程序异或这四部分的函数，它内部连续4块相同逻辑的内容(解密4个部分，按照上面图示)
// decode 解压缩后的so文件前面部分，对应这4个节（"phdr", ".rel.plt", ".rel.dyn", ".dynamic"）
// 从0xce69开始是真正的elf部分，它的magic（ELF）被填充了0
// decode_elf_seg就是把偏移从0-0xce68的数据decode出四个不同的部分
// 很简单一查看解压后的文件就能识别用了0xf1作为异或
extern "C" void recovery_so(uint8_t *uncompress_so,
                            SoSection *so_section);
// 查找shstrtab起始位置
extern "C" int find_string_forward(
    uint8_t *start,
    const char *target,
    int max_search);
// 修复section用，思想具备一般性，主要修复核心section，能让ida不报错误打开
// @1虽然抹掉了section，但还保留这shstrtab
// 同时编译的section比较具备一般性，这里代码修复仅适合这种布局的section
// 这种修复是完全依据section的顺序（前面保留的shstrtab决定）， 拿去修复别的文件可能会出错
// @2即使没有保留shstrtab也没关系，根据代码逻辑完全可以构造出完整的section
// 思想通用，代码通用，唯一不同，你需要自己构建shstrtab，同时赋予不同section的顺序
extern "C" int recover_elf_section(uint8_t *edata, uint32_t edata_len);
#endif