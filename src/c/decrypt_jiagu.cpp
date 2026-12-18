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
#include "decrypt_jiagu.h"
#include <string>

#include "md5.h"
#include "elf.h"
#include "miniz.h"

#define DEBUG
#ifdef DEBUG
void hexdump(const unsigned char *buf, unsigned int len)
{
    printf("\n==============================================================================\n");
    for (unsigned int i = 0; i < len; i += 16)
    {
        printf("%08x  ", i);

        // hex部分
        for (unsigned int j = 0; j < 16; j++)
        {
            if (i + j < len)
                printf("%02x ", buf[i + j]);
            else
                printf("   ");

            if (j == 7)
                printf(" ");
        }

        printf(" |");

        // ascii部分
        for (unsigned int j = 0; j < 16 && i + j < len; j++)
        {
            unsigned char c = buf[i + j];
            printf("%c", isprint(c) ? c : '.');
        }

        printf("|\n");
    }
    printf("==============================================================================\n");
}
#else
void hexdump(const unsigned char *buf, unsigned int len)
{
}
#endif

uint8_t *read_whole_file(const char *filename)
{
    FILE *fp;
    uint8_t *buffer;

    fp = fopen(filename, "rb");
    if (fp == NULL)
        return NULL;

    fseek(fp, 0, SEEK_END);

    long tell_size = ftell(fp);
    if (tell_size < 0)
    {
        fclose(fp);
        return NULL;
    }

    rewind(fp);

    buffer = (uint8_t *)malloc(tell_size);

    if (buffer == NULL)
    {
        fclose(fp);
        return NULL;
    }

    if (fread(buffer, 1, tell_size, fp) != tell_size)
    {
        free(buffer);
        fclose(fp);
        return NULL;
    }

    fclose(fp);

    return buffer;
}

void decocde_str(std::string str, char *out)
{
    for (int i = 0; i < str.length(); i++)
    {
        *out++ = str.at(i) ^ 16;
    }
}

void decrypt_string()
{ // StubApplication的字符串，通过decocde_str解密
    // getSystemContext;
    std::string in1 = "wudCicdu}S\u007F~duhd";
    // android.app.ActivityThread
    std::string in2 = "q~tb\u007Fyt>q``>QsdyfydiDxbuqt";
    // currentActivityThread
    std::string in3 = "sebbu~dQsdyfydiDxbuqt";
    // android.content.pm.PackageParser$Package
    std::string in4 = "q~tb\u007Fyt>s\u007F~du~d>`}>@qs{qwu@qbcub4@qs{qwu";
    // android.app.ActivityThread
    std::string in5 = "q~tb\u007Fyt>q``>QsdyfydiDxbuqt";
    // currentActivityThread
    std::string in6 = "sebbu~dQsdyfydiDxbuqt";
    // mHiddenApiWarningShown
    std::string in7 = "}Xyttu~Q`yGqb~y~wCx\u007Fg~";
    // com.jg.bh.ReportsTime
    std::string in8 = "s\u007F}>zw>rx>Bu`\u007FbdcDy}u";
    // RegisterActivityCallBacks
    std::string in9 = "BuwycdubQsdyfydiSq||Rqs{c";
}

/* Generate 32 round keys */
void sm4_setkey(uint32_t rk[32], const uint8_t key[16])
{
    uint32_t k[36];

    k[0] = load_be32(key) ^ SM4_FK[0];
    k[1] = load_be32(key + 4) ^ SM4_FK[1];
    k[2] = load_be32(key + 8) ^ SM4_FK[2];
    k[3] = load_be32(key + 12) ^ SM4_FK[3];

    for (int i = 0; i < 32; ++i)
    {
        k[i + 4] = k[i] ^
                   sm4_key_transform(
                       k[i + 1] ^
                       k[i + 2] ^
                       k[i + 3] ^
                       SM4_CK[i]);

        rk[i] = k[i + 4];
    }
}

/* Encrypt one 16-byte block */
void sm4_encrypt_block(
    const uint8_t input[16],
    uint8_t output[16],
    const uint32_t rk[32])
{
    uint32_t x[36];

    x[0] = load_be32(input);
    x[1] = load_be32(input + 4);
    x[2] = load_be32(input + 8);
    x[3] = load_be32(input + 12);

    for (int i = 0; i < 32; ++i)
    {
        x[i + 4] = x[i] ^
                   sm4_round_transform(
                       x[i + 1] ^
                       x[i + 2] ^
                       x[i + 3] ^
                       rk[i]);
    }

    /* SM4 output order: X35, X34, X33, X32 */
    store_be32(output, x[35]);
    store_be32(output + 4, x[34]);
    store_be32(output + 8, x[33]);
    store_be32(output + 12, x[32]);
}

/* Reconstructed sub_1fe4d8 */
int32_t sm4_decode(
    uint8_t *sm4_iv,
    uint8_t *encode_data,
    uint8_t *decode_data,
    uint32_t data_len,
    void *key)
{
    uint8_t s[128] = {0};

    if (sm4_iv && decode_data &&
        encode_data && data_len && key)
    {
        uint32_t rk[32];

        sm4_setkey(rk, (const uint8_t *)key);

        uint8_t *addr = encode_data;
        uint8_t *end = addr + data_len;

        int32_t index = 16;

        while (addr != end)
        {
            if (index == 16)
            {
                index = 0;
                sm4_encrypt_block(
                    (const uint8_t *)sm4_iv,
                    s,
                    rk);
            }

            uint8_t value = *(const uint8_t *)(uintptr_t)addr;
            addr++;
            sm4_iv[index] = (char)value;
            *decode_data++ = (char)(value ^ s[index]);
            index++;
        }
    }

    return 0;
}

void generate_key(
    const uint8_t *input,
    uint8_t *output,
    size_t output_len)
{
    for (size_t i = 0; i < output_len; i++)
    {
        uint8_t result = 0;

        for (int j = 0; j < 8; j++)
        {
            uint8_t b = input[i * 8 + j];

            uint8_t bit =
                (b ^ (b >> 2) ^ (b >> 4) ^ (b >> 6)) & 1;

            result |= bit << (7 - j);
        }

        output[i] = result;
    }
}

void custom_rc4(
    const uint8_t *key,
    size_t key_len,
    uint8_t *data,
    size_t data_len)
{
    uint8_t sbox[258];

    sbox[0x101] = 4;
    sbox[0x100] = 2;

    for (int i = 0; i < 256; i++)
    {
        sbox[i] = (uint8_t)i;
    }

    uint8_t j = 0;

    for (int i = 0; i < 256; i++)
    {
        j = (uint8_t)(j + key[i % key_len] + sbox[i]);

        uint8_t tmp = sbox[i];
        sbox[i] = sbox[j];
        sbox[j] = tmp;
    }

    sbox[0x100] = 3;
    sbox[0x101] = 5;

    for (size_t n = 0; n < data_len; n++)
    {
        sbox[0x100] += 2;

        uint8_t i = sbox[0x100];
        uint8_t j = (uint8_t)(sbox[i] + sbox[0x101] + 1);

        sbox[0x101] = j;

        uint8_t tmp = sbox[i];
        sbox[i] = sbox[j];
        sbox[j] = tmp;

        uint8_t index = (uint8_t)(sbox[sbox[0x101]] + sbox[sbox[0x100]]);

        data[n] ^= sbox[index];
    }
}

static const char *custom_shstrtab[] = {
    ".dynamic",
    ".dynstr",
    ".dynsym",
    ".rel.dyn",
    ".rel.plt",
    ".plt",
    ".fill",
    ".text",
    ".text1",
    ".init_array",
    ".fini_array",
    ".data",
    ".bss",
    ".data2_1",
    ".data2_2",
    ".got",
    ".data1",
    ".bss1",
    ".shstrtab"};
// 纯手扣 + 构造
void recover_out_so_section(const char *file, const char *nfile)
{
    size_t count = sizeof(custom_shstrtab) / sizeof(custom_shstrtab[0]);

    // 第一个字节保留为 '\0'
    size_t strtabsz = 1;

    for (size_t i = 0; i < count; i++)
    {
        strtabsz += strlen(custom_shstrtab[i]) + 1;
    }

    char *strtab = (char *)malloc(strtabsz);
    memset(strtab, 0, strtabsz);

    size_t shdrsz = (count + 1) * sizeof(Elf32_Shdr);
    Elf32_Shdr *shdrs = (Elf32_Shdr *)malloc(shdrsz);

    memset(shdrs, 0, shdrsz);

    size_t offset = 1;

    printf("section count:%d\n", count);
    for (size_t i = 0; i < count; i++)
    {
        Elf32_Shdr *shdr = &shdrs[i + 1];

        shdr->sh_name = offset;

        size_t len = strlen(custom_shstrtab[i]) + 1;
        memcpy(strtab + offset, custom_shstrtab[i], len);

        printf("section[%d]:sh_name offset:%zu-%s\n", i, offset, custom_shstrtab[i]);

        offset += len;
    }

    for (int i = 1; i < count + 1; i++)
    {
        Elf32_Shdr *_shdr = shdrs + i;
        printf("sh->name:%d\n", _shdr->sh_name);
    }

    printf("shstrtab size: %zu\n", strtabsz);

    int section_index = 1;
    Elf32_Shdr *dynamic = shdrs + section_index++;
    dynamic->sh_type = SHT_DYNAMIC;
    dynamic->sh_link = 2;
    dynamic->sh_addr = 0x2101dc;
    dynamic->sh_offset = dynamic->sh_addr - 0x140000; // 相差0x140000
    dynamic->sh_size = 0xb0;
    dynamic->sh_entsize = 8;
    dynamic->sh_flags = SHF_ALLOC | SHF_WRITE;
    dynamic->sh_addralign = 4;

    Elf32_Shdr *dynstr = shdrs + section_index++;
    dynstr->sh_type = SHT_STRTAB;
    dynstr->sh_addr = 0x21265c;
    dynstr->sh_offset = dynstr->sh_addr - 0x140000; // 相差0x140000
    dynstr->sh_size = 3530;
    dynstr->sh_flags = SHF_ALLOC;
    dynstr->sh_addralign = 1;

    Elf32_Shdr *dynsym = shdrs + section_index++;
    dynsym->sh_type = SHT_DYNSYM;
    dynsym->sh_link = 2;
    dynsym->sh_addr = 0x21028c;
    dynsym->sh_offset = dynsym->sh_addr - 0x140000; // 相差0x140000
    dynsym->sh_size = 0x1090;
    dynsym->sh_entsize = 16;
    dynsym->sh_flags = SHF_ALLOC;
    dynsym->sh_addralign = 4;

    Elf32_Shdr *reldyn = shdrs + section_index++;
    reldyn->sh_type = SHT_REL;
    reldyn->sh_link = 3;
    reldyn->sh_addr = 0x2121b4;
    reldyn->sh_offset = reldyn->sh_addr - 0x140000; // 相差0x140000
    reldyn->sh_size = 1192;
    reldyn->sh_entsize = 8;
    reldyn->sh_flags = SHF_ALLOC;
    reldyn->sh_addralign = 4;

    Elf32_Shdr *relplt = shdrs + section_index++;
    relplt->sh_type = SHT_REL;
    relplt->sh_link = 3;
    relplt->sh_addr = 0x211b7c;
    relplt->sh_offset = relplt->sh_addr - 0x140000; // 相差0x140000
    relplt->sh_size = 1592;
    relplt->sh_entsize = 8;
    relplt->sh_flags = SHF_ALLOC;
    relplt->sh_addralign = 4;

    Elf32_Shdr *plt = shdrs + section_index++;
    plt->sh_type = SHT_PROGBITS;
    plt->sh_offset = 0x6d64;
    plt->sh_addr = plt->sh_offset - 0x4000;
    plt->sh_size = 0x6e4;
    plt->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    plt->sh_addralign = 4;

    printf(".plt off:%x, addr:%x, size:%x\n", plt->sh_offset, plt->sh_addr, plt->sh_size);

    Elf32_Shdr *fill = shdrs + section_index++;
    fill->sh_type = SHT_PROGBITS;
    fill->sh_offset = 0x4000;
    fill->sh_addr = 0x0;
    fill->sh_size = 0x7450 - 0x4000;
    fill->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    fill->sh_addralign = 4;

    Elf32_Shdr *text = shdrs + section_index++;
    text->sh_type = SHT_PROGBITS;
    text->sh_addr = 0x1ec000;                   // 0x1ED790
    text->sh_offset = text->sh_addr - 0x12C000; // 0xc1790, 相差0x12C000
    text->sh_size = 0x05d4e;                    // 0x45be
    text->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    text->sh_addralign = 4;

    Elf32_Shdr *text1 = shdrs + section_index++;
    text1->sh_type = SHT_PROGBITS;
    // 下面的是最准确的
    text1->sh_offset = 0x7450;
    text1->sh_addr = fill->sh_size;
    text1->sh_size = 0x1e97c - text1->sh_addr; // 0x1752C;
    text1->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    text1->sh_addralign = 4;

    Elf32_Shdr *init_array = shdrs + section_index++;
    init_array->sh_type = SHT_INIT_ARRAY;
    init_array->sh_offset = 0x211b64 - 0x140000;
    init_array->sh_addr = 0x211b64;
    init_array->sh_size = 8;
    init_array->sh_flags = SHF_ALLOC | SHF_WRITE;
    init_array->sh_addralign = 4;

    Elf32_Shdr *fini_array = shdrs + section_index++;
    fini_array->sh_type = SHT_FINI_ARRAY;
    fini_array->sh_offset = 0x211b6c - 0x140000;
    fini_array->sh_addr = 0x211b6c;
    fini_array->sh_size = 0x10;
    fini_array->sh_flags = SHF_ALLOC | SHF_WRITE;
    fini_array->sh_addralign = 4;

    Elf32_Shdr *data = shdrs + section_index++;
    data->sh_type = SHT_PROGBITS;
    data->sh_offset = 0x023a58;
    data->sh_addr = 0x0002fa58;
    data->sh_size = 0x9ac8c;
    data->sh_flags = SHF_ALLOC | SHF_WRITE;
    data->sh_addralign = 4;

    Elf32_Shdr *bss = shdrs + section_index++;
    bss->sh_type = SHT_NOBITS;
    bss->sh_offset = data->sh_offset + data->sh_size;
    bss->sh_addr = data->sh_addr + data->sh_size;
    bss->sh_size = 0x1b8e2c - 0x9ac8c;
    bss->sh_flags = SHF_ALLOC | SHF_WRITE;
    bss->sh_addralign = 4;

    Elf32_Shdr *got = shdrs + section_index++;
    got->sh_type = SHT_PROGBITS;
    got->sh_addr = 0x0002fd20;
    got->sh_offset = 0x23d20; // 23d20, 0x23c20
    got->sh_size = 0x2e0;     // 0x8e0 , 0x2e0
    got->sh_flags = SHF_ALLOC | SHF_WRITE;
    got->sh_addralign = 4;

    Elf32_Shdr *data21 = shdrs + section_index++;
    data21->sh_type = SHT_PROGBITS;
    data21->sh_offset = 0x0d009c;
    data21->sh_addr = 0x0021009c;
    data21->sh_size = init_array->sh_offset - data21->sh_offset;
    data21->sh_flags = SHF_ALLOC | SHF_WRITE;
    data21->sh_addralign = 4;

    Elf32_Shdr *data22 = shdrs + section_index++;
    data22->sh_type = SHT_PROGBITS;
    data22->sh_offset = fini_array->sh_offset + fini_array->sh_size;
    data22->sh_addr = fini_array->sh_addr + fini_array->sh_size;
    data22->sh_size = 0x0338a - data21->sh_size - init_array->sh_size - fini_array->sh_size;
    data22->sh_flags = SHF_ALLOC | SHF_WRITE;
    data22->sh_addralign = 4;

    Elf32_Shdr *data1 = shdrs + section_index++;
    data1->sh_type = SHT_PROGBITS;
    data1->sh_offset = 0x0cfdcc;
    data1->sh_addr = 0x0020bdcc;
    data1->sh_size = 0x002d0;
    data1->sh_flags = SHF_ALLOC | SHF_WRITE;
    data1->sh_addralign = 4;

    Elf32_Shdr *bss1 = shdrs + section_index++;
    bss1->sh_type = SHT_NOBITS;
    bss1->sh_offset = data1->sh_offset + data1->sh_size;
    bss1->sh_addr = data1->sh_addr + data1->sh_size;
    bss1->sh_size = 0x00304 - data1->sh_size;
    bss1->sh_flags = SHF_ALLOC | SHF_WRITE;
    bss1->sh_addralign = 4;

    Elf32_Shdr *shdrstrtab = shdrs + count;
    shdrstrtab->sh_type = SHT_STRTAB;
    shdrstrtab->sh_size = strtabsz;
    shdrstrtab->sh_addralign = 1;

    unsigned char *fdata = read_whole_file(file);
    FILE *fp = fopen(nfile, "wb");
    Elf32_Ehdr *header = (Elf32_Ehdr *)fdata;
    hexdump(fdata + got->sh_offset, 0x100);
    header->e_shnum = count + 1;
    header->e_shstrndx = count;
    Elf32_Off old_section_off = header->e_shoff;
    header->e_shoff = header->e_shoff + strtabsz;

    fwrite(fdata, 1, old_section_off, fp);
    fflush(fp);
    shdrstrtab->sh_offset = old_section_off;
    fwrite(strtab, 1, strtabsz, fp);
    fflush(fp);
    fwrite(shdrs, 1, shdrsz, fp);
    fflush(fp);
    fclose(fp);

    free(fdata);
    free(shdrs);
    free(strtab);
}

int first_decode(const char *file, const char* pkgname)
{
    unsigned char digest[16];
    MD5_CTX md5;
    MD5Init(&md5);
    MD5Update(&md5, (unsigned char *)pkgname, strlen(pkgname));
    MD5Final(&md5, digest);
    hexdump(digest, 16);

    uint8_t *data = read_whole_file(file);
    printf("elf header size %x\n", sizeof(Elf32_Ehdr));
    Elf32_Ehdr *header = (Elf32_Ehdr *)data;
    Elf32_Phdr *phdr = (Elf32_Phdr *)(data + header->e_ehsize);

    uint32_t encode_data_start = (phdr + 1)->p_offset;
    printf("encode_data_start = %x\n", encode_data_start);

    uint8_t encode_data[0x44];
    memcpy(encode_data, (data + encode_data_start), 0x44);
    hexdump(encode_data, 0x44);

    uint8_t decode_data[0x44];
    memset(decode_data, 0, 0x44);
    uint8_t sm4_iv[16];
    memcpy(sm4_iv, digest, 16);
    uint8_t sm4_key[16];
    memcpy(sm4_key, digest, 16);
    sm4_decode(sm4_iv, encode_data, decode_data, 0x44, sm4_key);
    hexdump(decode_data, 0x44);

    // 计算了base64未见使用
    // extern char *base64_encode(const uint8_t *src, size_t src_len, size_t *out_len);
    // size_t out_len;
    // char* encoded = base64_encode((const unsigned char*)decode_data, 0x44, &out_len);

    // if (encoded) {
    //     printf("base64 encode (%zu bytes): %s\n", out_len, encoded);
    // }

    uint32_t base = 0;
    uint8_t *begin = base + (decode_data + 0x14);
    int32_t size = *(uint32_t *)(decode_data + 0x18);
    int32_t last = *(int32_t *)(begin + (size << 3));
    printf("begin(decode_data[0x14]) = %x, size(decode_data[0x18]) = %x, last = %x\n", *(uint32_t *)begin, size, last);

    char *data1 = (char *)calloc(size, 1); // 40大小
    memcpy(data1, (decode_data + 0x1c), size);
    hexdump((const unsigned char *)data1, size);

    char *data2 = (char *)calloc(size << 2, 1); // 160大小
    for (int32_t i = 0; i < size; i += 1)
        *(uint32_t *)((char *)data2 + (i << 2)) = *(uint32_t *)((char *)begin + (i << 2));
    hexdump((const unsigned char *)data2, size << 2);

    char mix[0x58];
    memset(mix, 0, 0x58);
    memcpy(mix, decode_data, 0x44);
    memcpy((mix + 0x44), (data + 0x4000 + 0x44), (0x58 - 0x44));
    hexdump((const unsigned char *)mix, 0x58);
    char *p_mix = mix;
    int m_count = *(int *)(p_mix + 0x44);
    for (int i = 0; i < m_count; i++)
    {
        int func = *(int *)(p_mix + 0x48 + (i << 2));
        printf("anti_debug[%d] = %x\n", i, func); // 对应sub_16250
    }

    // 0x151ac 即JNI_OoLoad -> 1878C(虚拟机vm入口:2878c) -> 17108(虚拟机vm)
    printf("JNI_OoLoad = %x\n", *(int *)(mix + 0x10));
    free(data1);
    free(data2);
    free(data);

    return 0;
}

void xor_data(uint8_t xor_key, uint8_t *data, uint32_t len)
{
    hexdump(data, 0x80);
    for (uint32_t i = 0; i < len; i++)
    {
        *data++ ^= xor_key;
    }
    hexdump((data - len), 0x80);
}

void recovery_so(uint8_t *uncompress_so,
                 SoSection *so_section)
{
    const uint8_t ELF_MAGIC[] = {0x7f, 0x45, 0x4c, 0x46};
    uint8_t *elf_data = uncompress_so + so_section->rel_elf_off;
    hexdump(elf_data, 0x10);
    // 回填ELF magic
    memcpy(elf_data, ELF_MAGIC, 4);
    hexdump(elf_data, 0x10);

    // 回填phdr
    hexdump(elf_data + 0x34, 0x10);
    memcpy(elf_data + 0x34, so_section->phdr, so_section->phdr_size);
    hexdump(elf_data + 0x34, 0x10);

    // 回填dynamic
    Elf32_Addr dynamic_off = 0;
    int phdr_num = so_section->phdr_size / sizeof(Elf32_Phdr);
    printf("recovery_so phdr_num:%x\n", phdr_num);
    for (int i = 0; i < phdr_num; i++)
    {
        Elf32_Phdr *phdr = (Elf32_Phdr *)so_section->phdr + i;
        if (phdr->p_type == PT_DYNAMIC)
        {
            dynamic_off = phdr->p_offset;
            break;
        }
    }

    printf("recovery_so dynamic_off in file:%x\n", dynamic_off);
    hexdump(elf_data + dynamic_off, 0x10);
    memcpy(elf_data + dynamic_off, so_section->dynamic, so_section->dynamic_size);
    hexdump(elf_data + dynamic_off, 0x10);

    // 没变形的elf文件没有问题
    // 这里默认rel.plt和rel.dyn虚拟地址和文件偏移一致（一般在第一个PT_LOAD），否则就会出现问题
    // 需要解析section，如果抹掉了section就无法对应到真正的文件偏移，需要解析phdr + dynamic结合才能获取文件偏移
    // 回填rel.plt和rel.dyn
    Elf32_Dyn *dyn = (Elf32_Dyn *)so_section->dynamic;
    for (Elf32_Dyn *d = dyn; d->d_tag != DT_NULL; ++d)
    {
        if (d->d_tag == DT_REL)
        {
            Elf32_Addr off = d->d_un.d_ptr;
            printf("recovery_so rel.dyn off in file:%x\n", off);
            hexdump(elf_data + off, 0x10);
            memcpy(elf_data + off, so_section->reldyn, so_section->reldyn_size);
            hexdump(elf_data + off, 0x10);
        }

        if (d->d_tag == DT_JMPREL)
        {
            Elf32_Addr off = d->d_un.d_ptr;
            printf("recovery_so rel.plt off in file:%x\n", off);
            hexdump(elf_data + off, 0x10);
            memcpy(elf_data + off, so_section->relplt, so_section->relplt_size);
            hexdump(elf_data + off, 0x10);
        }
    }
}

int xor_so_section(uint8_t *uncompress_so, SoSection *so_section)
{

    uint32_t rel_elf_start = 0;

    uint8_t *pdata = uncompress_so;
    uint8_t v_xor = uncompress_so[0];
    printf("xor_so_section v_xor:0x%x\n", v_xor);
    rel_elf_start += 1;

    pdata++;

    // 小端读取
    // phdr
    uint32_t phdr_size =
        (uint32_t)*pdata++ |
        ((uint32_t)*pdata++ << 8) |
        ((uint32_t)*pdata++ << 16) |
        ((uint32_t)*pdata++ << 24);
    printf("xor_so_section phdr size:0x%x\n", phdr_size);
    rel_elf_start += 4;
    so_section->phdr_size = phdr_size;
    so_section->phdr = uncompress_so + rel_elf_start;
    xor_data(v_xor, pdata, phdr_size);
    rel_elf_start += phdr_size;
    pdata += phdr_size;

    // relplt
    uint32_t relplt_size =
        (uint32_t)*pdata++ |
        ((uint32_t)*pdata++ << 8) |
        ((uint32_t)*pdata++ << 16) |
        ((uint32_t)*pdata++ << 24);
    printf("xor_so_section relplt size:0x%x\n", relplt_size);
    rel_elf_start += 4;
    so_section->relplt_size = relplt_size;
    so_section->relplt = uncompress_so + rel_elf_start;
    xor_data(v_xor, pdata, relplt_size);
    rel_elf_start += relplt_size;
    pdata += relplt_size;

    // reldyn
    uint32_t reldyn_size =
        (uint32_t)*pdata++ |
        ((uint32_t)*pdata++ << 8) |
        ((uint32_t)*pdata++ << 16) |
        ((uint32_t)*pdata++ << 24);
    printf("xor_so_section reldyn size:0x%x\n", reldyn_size);
    rel_elf_start += 4;
    so_section->reldyn_size = reldyn_size;
    so_section->reldyn = uncompress_so + rel_elf_start;
    xor_data(v_xor, pdata, reldyn_size);
    rel_elf_start += reldyn_size;
    pdata += reldyn_size;

    // dynamic
    uint32_t dynamic_size =
        (uint32_t)*pdata++ |
        ((uint32_t)*pdata++ << 8) |
        ((uint32_t)*pdata++ << 16) |
        ((uint32_t)*pdata++ << 24);
    printf("xor_so_section dynamic size:0x%x\n", dynamic_size);
    rel_elf_start += 4;
    so_section->dynamic_size = dynamic_size;
    so_section->dynamic = uncompress_so + rel_elf_start;
    xor_data(v_xor, pdata, dynamic_size);
    rel_elf_start += dynamic_size;
    pdata += dynamic_size;

    so_section->rel_elf_off = rel_elf_start;
    printf("xor_so_section rel elf start:0x%x\n", so_section->rel_elf_off);
    return 0;
}

int find_string_forward(
    uint8_t *start,
    const char *target,
    int max_search)
{
    uint8_t *_start = start - max_search;
    int target_len = strlen(target);

    if (target_len == 0 || max_search < target_len)
        return 0;

    for (size_t i = 0; i <= max_search; i++)
    {
        uint8_t *p = _start + i;

        if (memcmp(p, target, target_len) == 0)
            return max_search - i;
    }

    return 0;
}

static Elf32_Shdr *get_section_by_name(Elf32_Shdr *last_shdr, const char *strtab, const char *name)
{
    do
    {
        Elf32_Shdr *shdr = last_shdr--;
        if (strcmp((strtab + shdr->sh_name), name) == 0)
        {
            printf("get_section_by_name find %s, this:%s\n", name, (strtab + shdr->sh_name));
            return shdr;
        }
    } while (last_shdr);

    return NULL;
}

static int get_section_index_by_name(Elf32_Shdr *last_shdr, int max_index, const char *strtab, const char *name)
{
    int index = max_index;
    do
    {
        Elf32_Shdr *shdr = last_shdr--;
        index--;

        if (strcmp((strtab + shdr->sh_name), name) == 0)
        {
            printf("get_section_index_by_name find %s, this:%s\n", name, (strtab + shdr->sh_name));
            return index;
        }
    } while (last_shdr);

    return -1;
}

static int32_t decode_prel31(uint32_t value)
{
    return ((int32_t)(value << 1)) >> 1;
}


#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#define DW_EH_PE_ABSPTR   0x00
#define DW_EH_PE_UDATA4   0x03
#define DW_EH_PE_SDATA4   0x0B
#define DW_EH_PE_PCREL    0x10
#define DW_EH_PE_DATAREL  0x30
#define DW_EH_PE_INDIRECT 0x80

/*
 * hdr_data:
 *     .eh_frame_hdr 在 ELF 文件缓冲区中的地址
 *
 * hdr_vaddr:
 *     .eh_frame_hdr 在 ELF 中的虚拟地址
 *
 * eh_frame_vaddr:
 *     输出 .eh_frame 的虚拟地址
 */
static bool get_eh_frame_addr(
    const uint8_t *hdr_data,
    uint32_t hdr_vaddr,
    uint32_t *eh_frame_vaddr)
{
    if (!hdr_data || !eh_frame_vaddr)
        return false;

    if (hdr_data[0] != 1)
        return false;

    uint8_t encoding = hdr_data[1];

    if (encoding == 0xFF)
        return false;

    const uint8_t *cursor = hdr_data + 4;

    uint32_t field_vaddr = hdr_vaddr + 4;

    uint32_t value = 0;

    switch (encoding & 0x0F) {
    case DW_EH_PE_ABSPTR:
    case DW_EH_PE_UDATA4:
        memcpy(&value, cursor, 4);
        break;

    case DW_EH_PE_SDATA4: {
        int32_t offset;
        memcpy(&offset, cursor, 4);
        value = (uint32_t)offset;
        break;
    }

    default:
        return false;
    }

    switch (encoding & 0x70) {
    case 0x00:
        break;

    case DW_EH_PE_PCREL:
        value += field_vaddr;
        break;

    case DW_EH_PE_DATAREL:
        value += hdr_vaddr;
        break;

    default:
        return false;
    }

    if (encoding & DW_EH_PE_INDIRECT) {
        return false;
    }

    *eh_frame_vaddr = value;
    return true;
}


int recover_elf_section(uint8_t *edata, uint32_t edata_len)
{
    uint8_t *rel_elf = edata;
    uint32_t rel_elf_len = edata_len;
    // 修复section
    Elf32_Ehdr *elf_header = (Elf32_Ehdr *)rel_elf;
    printf("recover_elf_section elf section off:0x%x\n", elf_header->e_shoff);
    elf_header->e_shoff = rel_elf_len - elf_header->e_shnum * elf_header->e_shentsize;
    printf("recover_elf_section elf section off:0x%x\n", elf_header->e_shoff);
    // 修复section
    Elf32_Shdr *shdr = (Elf32_Shdr *)(rel_elf + elf_header->e_shoff);

    // 先修复shstrtab
    Elf32_Shdr *shstrtab = shdr + elf_header->e_shstrndx;
    int s_shstrtab_off = find_string_forward((rel_elf + elf_header->e_shoff), ".shstrtab", 0x300);
    // 这里-1的目的是像前移动，最前面的是\0
    Elf32_Off shstrtab_off = (Elf32_Off)(elf_header->e_shoff - s_shstrtab_off - 1);
    printf("recover_elf_section shstrtab off:%x\n", shstrtab_off);
    shstrtab->sh_offset = shstrtab_off;
    shstrtab->sh_addralign = 1;
    shstrtab->sh_size = s_shstrtab_off - 1;
    shstrtab->sh_name = 1;
    shstrtab->sh_type = SHT_STRTAB;
    printf("recover_elf_section shstrtab size:0x%x\n", shstrtab->sh_size);

    char *strtab_ptr = (char *)(rel_elf + shstrtab->sh_offset); // \0
    hexdump((uint8_t *)strtab_ptr, shstrtab->sh_size);
    printf("recover_elf_section str[1]:%s\n", strtab_ptr + 1);
    int str_index = 1 + strlen(strtab_ptr + 1) + 1; // 移出第一个\0.shstrtab\0
    printf("recover_elf_section next str index:%x\n", str_index);
    strtab_ptr += str_index;
    int section_plt_index = 0;

    // 先修复节名字
    for (int i = 1; i < elf_header->e_shnum - 1; i++)
    {
        Elf32_Shdr *_shdr = shdr + i;
        _shdr->sh_name = str_index;
        printf("recover_elf_section recover section[%d] name:%s\n", i, strtab_ptr);
        // 这里复用了.plt
        if (strncmp(strtab_ptr, ".rel.plt", strlen(".rel.plt")) == 0)
        {
            section_plt_index += i + 1;
            str_index += 4; // .rel
            strtab_ptr += 4;
            continue;
        }

        if (i == section_plt_index)
        {
            str_index += 5; // .plt\0
            strtab_ptr += 5;
            continue;
        }

        int word_sz = strlen(strtab_ptr) + 1;
        str_index += word_sz;
        strtab_ptr += word_sz;
    }

    Elf32_Shdr *last_ehdr = shdr + elf_header->e_shnum - 1;

    strtab_ptr = (char *)(rel_elf + shstrtab->sh_offset);
    Elf32_Shdr *dynamic = get_section_by_name(last_ehdr, strtab_ptr, ".dynamic");
    if (!dynamic)
    {
        perror("recover_elf_section find .dynamic fail\n");
        return -1;
    }

    Elf32_Shdr *hash = get_section_by_name(last_ehdr, strtab_ptr, ".hash");
    Elf32_Shdr *reldyn = get_section_by_name(last_ehdr, strtab_ptr, ".rel.dyn");
    Elf32_Shdr *relplt = get_section_by_name(last_ehdr, strtab_ptr, ".rel.plt");
    Elf32_Shdr *plt = get_section_by_name(last_ehdr, strtab_ptr, ".plt");
    Elf32_Shdr *dynsym = get_section_by_name(last_ehdr, strtab_ptr, ".dynsym");
    Elf32_Shdr *dynstr = get_section_by_name(last_ehdr, strtab_ptr, ".dynstr");
    Elf32_Shdr *init_array = get_section_by_name(last_ehdr, strtab_ptr, ".init_array");
    Elf32_Shdr *fini_array = get_section_by_name(last_ehdr, strtab_ptr, ".fini_array");
    Elf32_Shdr *data = get_section_by_name(last_ehdr, strtab_ptr, ".data");
    Elf32_Shdr *arm_exidx = get_section_by_name(last_ehdr, strtab_ptr, ".ARM.exidx");
    if (!hash || !reldyn || !relplt || !plt || !dynsym || !dynstr || !init_array || !fini_array || !data || !arm_exidx)
    {
        printf("recover_elf_section find .hash .rel.dyn .rel.plt .plt .dynsym .dynstr .init_array .fini_array .data arm_exidx fail\n");
        return -1;
    }

    int dynstr_index = get_section_index_by_name(last_ehdr, elf_header->e_shnum, strtab_ptr, ".dynstr");
    if (dynstr_index == -1)
    {
        perror("recover_elf_section find .dynstr fail\n");
        return -1;
    }

    printf("recover_elf_section .dynstr index:%d\n", dynstr_index);

    int dynsym_index = get_section_index_by_name(last_ehdr, elf_header->e_shnum, strtab_ptr, ".dynsym");
    if (dynsym_index == -1)
    {
        perror("recover_elf_section find .dynsym fail\n");
        return -1;
    }

    printf("recover_elf_section .dynsym index:%d\n", dynsym_index);

    int got_index = get_section_index_by_name(last_ehdr, elf_header->e_shnum, strtab_ptr, ".got");
    if (got_index == -1)
    {
        perror("recover_elf_section find .got fail\n");
        return -1;
    }

    printf("recover_elf_section .got index:%d\n", got_index);

    Elf32_Off virt_to_off = 0;
    Elf32_Phdr *pt_load2 = NULL;
    Elf32_Phdr *gnu_eh_frame = NULL;
    Elf32_Dyn *pdynamic = NULL;
    Elf32_Phdr *phdr = (Elf32_Phdr *)(rel_elf + elf_header->e_phoff);
    printf("recover_elf_section phdr num:%d\n", elf_header->e_phnum);
    for (int i = 0; i < elf_header->e_phnum; i++)
    {
        if (pdynamic && virt_to_off && arm_exidx->sh_addr && gnu_eh_frame)
        {
            break;
        }

        Elf32_Phdr *_phdr = phdr + i;
        if (_phdr->p_type == PT_LOAD && _phdr->p_vaddr != 0)
        { // 第二个PT_LOAD 
            virt_to_off = _phdr->p_vaddr - _phdr->p_offset;
            printf("recover_elf_section virt_to_off:0x%x\n", virt_to_off);
            pt_load2 = _phdr;
            continue;
        }

        if (_phdr->p_type == PT_DYNAMIC)
        {
            pdynamic = (Elf32_Dyn *)(rel_elf + _phdr->p_offset);
            dynamic->sh_addr = _phdr->p_vaddr;
            dynamic->sh_offset = _phdr->p_offset;
            dynamic->sh_size = _phdr->p_filesz;
            dynamic->sh_type = SHT_DYNAMIC;
            dynamic->sh_entsize = sizeof(Elf32_Dyn);
            dynamic->sh_addralign = 4;
            dynamic->sh_link = dynstr_index;
            dynamic->sh_flags = SHF_ALLOC | SHF_WRITE;
            continue;
        }

        if (_phdr->p_type == PT_GNU_EH_FRAME)
        {
            gnu_eh_frame = _phdr;
            continue;
        }

        if (_phdr->p_type == PT_ARM_EXIDX)
        {
            arm_exidx->sh_offset = arm_exidx->sh_addr = _phdr->p_vaddr;
            arm_exidx->sh_type = SHT_ARM_EXIDX;
            arm_exidx->sh_flags = SHF_ALLOC | SHF_LINK_ORDER;
            arm_exidx->sh_size = _phdr->p_memsz;
            typedef struct
            {
                uint32_t function_offset;
                uint32_t content;
            } Elf32_Exidx;
            arm_exidx->sh_entsize = sizeof(Elf32_Exidx);
            continue;
        }
    }

    uint32_t reldyn_size = 0;
    uint32_t relplt_size = 0;
    uint32_t dynstr_size = 0;
    uint32_t init_array_size = 0;
    uint32_t fini_array_size = 0;
    Elf32_Addr got_plt_addr = 0;

    Elf32_Shdr *got = get_section_by_name(last_ehdr, strtab_ptr, ".got");
    if (!got)
    {
        perror("recover_elf_section find .got fail\n");
        return -1;
    }

    for (Elf32_Dyn *d = pdynamic; d->d_tag != DT_NULL; ++d)
    {
        switch (d->d_tag)
        {
        case DT_HASH: // 解析DT_HASH
            hash->sh_addr = hash->sh_offset = d->d_un.d_ptr;
            hash->sh_type = SHT_HASH;
            hash->sh_entsize = 4;
            hash->sh_flags = SHF_ALLOC;
            hash->sh_link = dynsym_index;
            hash->sh_addralign = 4;
            break;
        case DT_REL:
            reldyn->sh_addr = reldyn->sh_offset = d->d_un.d_ptr;
            reldyn->sh_type = SHT_REL;
            reldyn->sh_entsize = sizeof(Elf32_Rel);
            reldyn->sh_link = dynsym_index;
            reldyn->sh_addralign = 4;
            reldyn->sh_flags = SHF_ALLOC;
            break;
        case DT_RELSZ:
            reldyn_size = d->d_un.d_val;
            break;
        case DT_SYMTAB: // 解析动态符号表，对应.dynsym
            dynsym->sh_addr = dynsym->sh_offset = d->d_un.d_ptr;
            dynsym->sh_type = SHT_DYNSYM;
            dynsym->sh_entsize = sizeof(Elf32_Sym);
            dynsym->sh_link = dynstr_index;
            dynsym->sh_addralign = 4;
            dynsym->sh_flags = SHF_ALLOC;
            dynsym->sh_info = 1;
            break;
        case DT_JMPREL: // 解析plt重定位表（主要用于函数重定位），相当于.rel.plt
            relplt->sh_addr = relplt->sh_offset = d->d_un.d_ptr;
            relplt->sh_type = SHT_REL;
            relplt->sh_entsize = sizeof(Elf32_Rel);
            relplt->sh_link = dynsym_index;
            relplt->sh_addralign = 4;
            relplt->sh_flags = SHF_ALLOC | SHF_INFO_LINK;
            relplt->sh_info = got_index;
            break;
        case DT_PLTRELSZ: // relplt大小
            relplt_size = d->d_un.d_val;
            break;
        case DT_PLTGOT: // 解析用于plt的got区域，类似于.got.plt
            got_plt_addr = d->d_un.d_ptr;
            break;
        case DT_STRTAB: // 对应.dynstr
            dynstr->sh_addr = dynstr->sh_offset = d->d_un.d_ptr;
            dynstr->sh_type = SHT_STRTAB;
            dynstr->sh_addralign = 1;
            dynstr->sh_flags = SHF_ALLOC;
            break;
        case DT_STRSZ: // 对应.dynstr大小
            dynstr_size = d->d_un.d_val;
            break;
        case DT_INIT_ARRAY:
            init_array->sh_addr = d->d_un.d_ptr;
            init_array->sh_offset = d->d_un.d_ptr - virt_to_off;
            init_array->sh_type = SHT_INIT_ARRAY;
            init_array->sh_flags = SHF_ALLOC | SHF_WRITE;
            init_array->sh_addralign = 4;
            init_array->sh_entsize = 4;
            break;
        case DT_INIT_ARRAYSZ:
            init_array_size = d->d_un.d_val;
            break;
        case DT_FINI_ARRAY:
            fini_array->sh_addr = d->d_un.d_ptr;
            fini_array->sh_offset = d->d_un.d_ptr - virt_to_off;
            fini_array->sh_type = SHT_FINI_ARRAY;
            fini_array->sh_flags = SHF_ALLOC | SHF_WRITE;
            fini_array->sh_addralign = 4;
            fini_array->sh_entsize = 4;
            break;
        case DT_FINI_ARRAYSZ:
            fini_array_size = d->d_un.d_val;
            break;
        default:
            break;
        }
    }

    init_array->sh_size = init_array_size;
    fini_array->sh_size = fini_array_size;
    reldyn->sh_size = reldyn_size;
    relplt->sh_size = relplt_size;
    dynstr->sh_size = dynstr_size;
    dynsym->sh_size = dynstr->sh_offset - dynsym->sh_offset;

    // hash的大小通过这个计算， 但这个elf文件.hash和.rel.dyn相邻，因此直接赋值
    // typedef struct {
    //     uint32_t nbucket;  // bucket 数量
    //     uint32_t nchain;   // chain 数量，通常等于 .dynsym 符号数量
    //     uint32_t bucket[nbucket];
    //     uint32_t chain[nchain];
    // } Elf32_HashTable;
    hash->sh_size = reldyn->sh_offset - hash->sh_offset;

    plt->sh_addr = plt->sh_offset = relplt->sh_addr + relplt->sh_size;
    plt->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    plt->sh_type = SHT_PROGBITS;
    plt->sh_addralign = 4;

    got->sh_addr = dynamic->sh_addr + dynamic->sh_size;
    got->sh_offset = got->sh_addr - virt_to_off;
    got->sh_type = SHT_PROGBITS;
    got->sh_flags = SHF_ALLOC | SHF_WRITE;
    got->sh_addralign = 4;
    // + 3*4个是编译器预留的3个固定的跳转stub
    printf("recover_elf_section got_plt_addr :0x%x, relplt size:0x%x\n", got_plt_addr, relplt_size);
    got->sh_size = got_plt_addr - dynamic->sh_addr - dynamic->sh_size + (relplt_size / sizeof(Elf32_Rel)) * 4 + 12;
    printf("recover_elf_section got size:0x%x\n", got->sh_size);
    data->sh_addr = got->sh_addr + got->sh_size;
    data->sh_offset = data->sh_addr - virt_to_off;
    data->sh_type = SHT_PROGBITS;
    data->sh_flags = SHF_ALLOC | SHF_WRITE;
    data->sh_addralign = 4;

    // .plt
    uint32_t plt_count = relplt_size / sizeof(Elf32_Rel);
    // 这个随便用ida打开一个plt看看就能知道
    // ARM32 传统 PLT 每个 PLT Entry 通常占用 12 字节（3 条 ARM 指令，每条 4 字节）
    // ADD   IP, PC, #...
    // ADD   IP, IP, #...
    // LDR   PC, [IP, #...]
    // 因此*12
    // + 3还是预留3个stub
    uint32_t plt_size = (plt_count + 3) * 12;
    plt->sh_size = plt_size;
    plt->sh_type = SHT_PROGBITS;
    plt->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    plt->sh_addralign = 4;

    Elf32_Shdr *text = get_section_by_name(last_ehdr, strtab_ptr, ".text");
    if (!text)
    {
        perror("recover_elf_section find .text fail\n");
        return -1;
    }
    // .text
    text->sh_type = SHT_PROGBITS;
    text->sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    text->sh_offset = text->sh_addr = plt->sh_addr + plt->sh_size;
    text->sh_size = arm_exidx->sh_addr - virt_to_off - text->sh_addr;
    text->sh_link = 0;
    text->sh_info = 0;
    text->sh_addralign = 4;
    text->sh_entsize = 0;

    arm_exidx->sh_link = get_section_index_by_name(last_ehdr, elf_header->e_shnum, strtab_ptr, ".text");
    // .ARM.extab本来不想恢复，因为这些节完全够用了
    // 关于.ARM.extab这个是让AI帮我写的
    typedef struct
    {
        Elf32_Addr function_offset;
        Elf32_Addr unwind;
    } Elf32_Exidx;

    Elf32_Addr arm_extab_min_addr = UINT32_MAX;
    Elf32_Addr arm_extab_max_addr = 0;
    Elf32_Addr extab_addr = 0;

    int arm_exidx_count = arm_exidx->sh_size / arm_exidx->sh_entsize;

    Elf32_Exidx *exidx =
        (Elf32_Exidx *)(rel_elf + arm_exidx->sh_offset);

    for (int i = 0; i < arm_exidx_count; i++)
    {
        Elf32_Exidx *entry = &exidx[i];

        Elf32_Addr unwind = entry->unwind;

        // 排除内嵌 compact unwind 和 EXIDX_CANTUNWIND
        if ((unwind & 0x80000000) == 0 && unwind != 1)
        {
            // 第二个 DWORD 自身的虚拟地址
            Elf32_Addr p = arm_exidx->sh_addr + i * 8 + 4;

            // 计算 .ARM.extab 目标地址
            extab_addr = p + decode_prel31(unwind);

            if (extab_addr < arm_extab_min_addr)
                arm_extab_min_addr = extab_addr;

            if (extab_addr > arm_extab_max_addr)
                arm_extab_max_addr = extab_addr;
        }
    }

    Elf32_Shdr *arm_extab = get_section_by_name(last_ehdr, strtab_ptr, ".ARM.extab");
    if (!arm_extab)
    {
        perror("recover_elf_section find .ARM.extab fail\n");
        return -1;
    }

    if (arm_extab_min_addr != UINT32_MAX)
    {
        printf("recover_elf_section .ARM.extab start: 0x%08x\n", arm_extab_min_addr);
        printf("recover_elf_section .ARM.extab max ref: 0x%08x\n", arm_extab_max_addr);

        arm_extab->sh_type = SHT_PROGBITS;
        arm_extab->sh_flags = SHF_ALLOC;
        arm_extab->sh_addr = arm_extab->sh_offset = arm_extab_min_addr;
        arm_extab->sh_size = arm_extab_max_addr - arm_extab->sh_offset;
        arm_extab->sh_addralign = 4;
    }

    // .data
    data->sh_type = SHT_PROGBITS;
    data->sh_flags = SHF_ALLOC | SHF_WRITE;
    data->sh_size = (pt_load2->p_vaddr + pt_load2->p_filesz) - data->sh_addr;
    data->sh_addralign = 4;

    Elf32_Shdr *bss = get_section_by_name(last_ehdr, strtab_ptr, ".bss");
    if (!bss)
    {
        perror("recover_elf_section find .bss fail\n");
        return -1;
    }

    bss->sh_addr = data->sh_addr + data->sh_size;
    bss->sh_offset = bss->sh_addr - virt_to_off;
    bss->sh_size = (pt_load2->p_vaddr + pt_load2->p_memsz) - bss->sh_addr;
    bss->sh_type = SHT_NOBITS;
    bss->sh_flags = SHF_ALLOC | SHF_WRITE;
    bss->sh_addralign = 4;
    // 关于.eh_frame_hdr 可以通过解析phdr的GNU_EH_FRAME恢复
    // 同理.eh_frame可以通过解析恢复后的.eh_frame_hdr恢复
    // 接着有了.eh_frame的起始地址， 用它.ARM.extab的结束地址 - .eh_frame 起始地址就可以
    // 恢复.rodata
    // .eh_frame_hdr 地址 + 长度 就是.data.rel.ro[...]的起始地址
    // .fini_array 可能就是.data.rel.ro[...]的结束地址(这里存在4字节对齐)
    Elf32_Shdr *ehframe_hdr = get_section_by_name(last_ehdr, strtab_ptr, ".eh_frame_hdr");
    if (!ehframe_hdr)
    {
        perror("recover_elf_section find .ehframe_hdr fail\n");
        return -1;
    }
    ehframe_hdr->sh_offset = ehframe_hdr->sh_addr = gnu_eh_frame->p_offset;
    ehframe_hdr->sh_size = gnu_eh_frame->p_memsz;
    ehframe_hdr->sh_type = SHT_PROGBITS;
    ehframe_hdr->sh_addralign = 4;
    ehframe_hdr->sh_flags = SHF_ALLOC;

    // 获取eh_frame首地址是让AI帮我写的
    Elf32_Off eh_frame_vaddr = 0;

    if (get_eh_frame_addr(
        rel_elf + ehframe_hdr->sh_offset, ehframe_hdr->sh_offset, &eh_frame_vaddr))
    {
        printf("recover_elf_section .eh_frame addr: 0x%08x\n", eh_frame_vaddr);
    }

    Elf32_Shdr *eh_frame = get_section_by_name(last_ehdr, strtab_ptr, ".eh_frame");
    if (!eh_frame)
    {
        perror("recover_elf_section find .eh_frame fail\n");
        return -1;
    }
    eh_frame->sh_offset = eh_frame->sh_addr = eh_frame_vaddr;
    eh_frame->sh_size = ehframe_hdr->sh_offset - eh_frame->sh_offset;
    eh_frame->sh_type = SHT_PROGBITS;
    eh_frame->sh_addralign = 4;
    eh_frame->sh_flags = SHF_ALLOC;

    Elf32_Shdr *rodata = get_section_by_name(last_ehdr, strtab_ptr, ".rodata");
    if (!rodata)
    {
        perror("recover_elf_section find .rodata fail\n");
        return -1;
    }

    rodata->sh_addr = rodata->sh_offset = arm_extab->sh_offset + arm_extab->sh_size;
    rodata->sh_type = SHT_PROGBITS;
    rodata->sh_addralign = 16;
    rodata->sh_flags = SHF_ALLOC;
    rodata->sh_size = eh_frame->sh_offset - rodata->sh_offset;

    Elf32_Shdr *datarel_rolocal = get_section_by_name(last_ehdr, strtab_ptr, ".data.rel.ro.local");
    if (!datarel_rolocal)
    {
        perror("recover_elf_section find .data.rel.ro.local fail\n");
        return -1;
    }

    datarel_rolocal->sh_addr = pt_load2->p_paddr;
    datarel_rolocal->sh_offset = pt_load2->p_offset;
    // 这里严谨的逻辑是找到.data.rel.ro.local下一个位置的节，然后用这个节操作，这里省略直接用.fini_array了
    datarel_rolocal->sh_size = fini_array->sh_addr - datarel_rolocal->sh_addr;
    datarel_rolocal->sh_type = SHT_PROGBITS;
    datarel_rolocal->sh_addralign = 4;
    datarel_rolocal->sh_flags = SHF_ALLOC | SHF_WRITE;

    Elf32_Shdr *data_relro = get_section_by_name(last_ehdr, strtab_ptr, ".data.rel.ro");
    if (!data_relro)
    {
        perror("recover_elf_section find .data.rel.ro fail\n");
        return -1;
    }

    data_relro->sh_addr = init_array->sh_addr + init_array->sh_size;
    data_relro->sh_offset = init_array->sh_offset + init_array->sh_size;
    // 这里严谨的逻辑是找到.data.rel.ro上下位置的节，然后用这个节操作，
    //这里省略直接用.init_array和.dynamic了
    data_relro->sh_size = dynamic->sh_addr - data_relro->sh_addr;
    data_relro->sh_type = SHT_PROGBITS;
    data_relro->sh_addralign = 4;
    data_relro->sh_flags = SHF_ALLOC | SHF_WRITE;

    return 0;
}

//  对jiagu so处理的入口
int decode_so(const char *file, const char *ofile, uint32_t start, uint32_t len)
{
    printf("decode_so input file:%s\n", file);
    printf("decode_so output file:%s\n", ofile);
    printf("decode_so protected so at off:0x%x, len:0x%x\n", start, len);

    unsigned char *out_so_data = read_whole_file(file);
    if (!out_so_data)
    {
        printf("decode_so read file:%s failed!", file);
        return -1;
    }

    DecryptStruct decrypt_struct;
    decrypt_struct.key_data = out_so_data + KEYDATA_OFFSET;
    decrypt_struct.key_data_len = KEYDATA_LENGTH;

    unsigned char *protected_so_data = (unsigned char *)malloc(len);
    if (!protected_so_data)
    {
        printf("decode_so malloc protected so data failed!");
        free(out_so_data);
        return -1;
    }

    memcpy(protected_so_data, (out_so_data + start), len);
    hexdump(protected_so_data, 0x80);

    uint8_t key_data_input[INPUT_LENGTH];
    uint8_t key[KEY_LENGTH];
    memcpy(key_data_input, decrypt_struct.key_data + INPUT_OFFSET, INPUT_LENGTH);

    generate_key(key_data_input, key, KEY_LENGTH);
    hexdump(key, KEY_LENGTH);
    // 这个是最终的key
    // uint8_t key[] = {0x76, 0x56, 0x57, 0x34, 0x23, 0x91, 0x23, 0x53, 0x56, 0x74};
    // 先解密
    custom_rc4(key, 0xa, protected_so_data, len);
    hexdump(protected_so_data, 0x80);
    // 解压
    // 读取前 4 字节，小端序表示预期解压长度
    uint32_t uncompress_so_len =
        (uint32_t)protected_so_data[0] |
        ((uint32_t)protected_so_data[1] << 8) |
        ((uint32_t)protected_so_data[2] << 16) |
        ((uint32_t)protected_so_data[3] << 24);

    printf("decode_so protected_so_data uncompress size:0x%x\n", uncompress_so_len);
    uint8_t *uncompress_so_data = (uint8_t *)malloc(uncompress_so_len);
    if (!uncompress_so_data)
    {
        printf("decode_so malloc uncompress_so failed!");
        free(out_so_data);
        free(protected_so_data);
        return -1;
    }
    mz_ulong dest_len = uncompress_so_len;
    int ret = mz_uncompress(uncompress_so_data,
                            &dest_len, protected_so_data + 4,
                            (mz_ulong)(uncompress_so_len - 4));
    if (ret != Z_OK)
    {
        printf("decode_so zlib decompress failed: %d\n", ret);
        free(out_so_data);
        free(protected_so_data);
        free(uncompress_so_data);
        return -1;
    }

    printf("decode_so expected size: %u\n", uncompress_so_len);
    printf("decode_so actual size:   %lu\n", (unsigned long)dest_len);

    if (dest_len != uncompress_so_len)
    {
        printf("decode_so decompressed size mismatch\n");
        free(out_so_data);
        free(protected_so_data);
        free(uncompress_so_data);
        return -1;
    }

    hexdump(uncompress_so_data, 0x80);

    // xor 文件前面四个部分
    SoSection so_section;
    memset(&so_section, 0, sizeof(SoSection));
    xor_so_section(uncompress_so_data, &so_section);

    // 回填文件
    recovery_so(uncompress_so_data, &so_section);

    uint8_t *rel_elf = (uncompress_so_data + so_section.rel_elf_off);
    uint32_t rel_elf_len = uncompress_so_len - so_section.rel_elf_off;

    // 修复section
    if (recover_elf_section(rel_elf, rel_elf_len) != 0)
    {
        printf("decode_so recover elf section fail\n");
        free(uncompress_so_data);
        free(protected_so_data);
        free(out_so_data);
        return -1;
    }

    // 这里so已经完全被恢复，把它保存到新文件
    FILE *fp = fopen(ofile, "wb");
    fwrite(rel_elf, rel_elf_len, 1, fp);
    fflush(fp);
    fclose(fp);

    free(uncompress_so_data);
    free(protected_so_data);
    free(out_so_data);

    return 0;
}
