/*
 * SAFER+ CLI Utility
 * Windows command-line tool for encrypting/decrypting files using SAFER+ algorithm
 * Based on code from Bruce Schneier's "Applied Cryptography"
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>

#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#endif

#include "std_defs.h"

/* Forward declarations */
extern u4byte *set_key(const u4byte in_key[], const u4byte key_len);
extern void encrypt(const u4byte in_blk[4], u4byte out_blk[4]);
extern void decrypt(const u4byte in_blk[4], u4byte out_blk[4]);

/* Function to read key from file */
int read_key_from_file(const char *filename, u1byte *key_buffer, int max_key_len)
{
    FILE *key_file = fopen(filename, "rb");
    if (!key_file) {
        fprintf(stderr, "Ошибка: не удалось открыть файл ключа '%s': %s\n", 
                filename, strerror(errno));
        return 0;
    }
    
    size_t bytes_read = fread(key_buffer, 1, max_key_len, key_file);
    fclose(key_file);
    
    if (bytes_read == 0) {
        fprintf(stderr, "Ошибка: файл ключа пуст или не может быть прочитан\n");
        return 0;
    }
    
    return (int)bytes_read;
}

/* Function to parse hex key string */
int parse_hex_key(const char *hex_str, u1byte *key_buffer, int max_len)
{
    int len = strlen(hex_str);
    if (len % 2 != 0 || len / 2 > max_len) {
        return 0;
    }
    
    for (int i = 0; i < len / 2; i++) {
        char hex_byte[3] = {hex_str[i*2], hex_str[i*2+1], 0};
        key_buffer[i] = (u1byte)strtol(hex_byte, NULL, 16);
    }
    
    return len / 2;
}

/* Function to print usage */
void print_usage(const char *prog_name)
{
    fprintf(stderr, "Использование: %s [опции]\n\n", prog_name);
    fprintf(stderr, "Опции:\n");
    fprintf(stderr, "  -e               Шифрование (по умолчанию)\n");
    fprintf(stderr, "  -d               Дешифрование\n");
    fprintf(stderr, "  -i <файл>        Входной файл (обязательно)\n");
    fprintf(stderr, "  -o <файл>        Выходной файл (обязательно)\n");
    fprintf(stderr, "  -k <ключ>        Ключ в виде hex-строки (16, 24 или 32 байта)\n");
    fprintf(stderr, "  -kf <файл>       Файл с ключом (16, 24 или 32 байта)\n");
    fprintf(stderr, "  -h               Показать эту справку\n\n");
    fprintf(stderr, "Примеры:\n");
    fprintf(stderr, "  %s -e -i plain.txt -o encrypted.bin -k 00112233445566778899aabbccddeeff\n", prog_name);
    fprintf(stderr, "  %s -d -i encrypted.bin -o decrypted.txt -kf key.bin\n\n", prog_name);
    fprintf(stderr, "Примечание: Размер ключа должен быть 16 байт (128 бит), 24 байта (192 бит) или 32 байта (256 бит)\n");
}

/* Function to pad data to 16-byte boundary using PKCS#7 */
size_t pad_data(u1byte *data, size_t len)
{
    u1byte pad_value = (u1byte)(16 - (len % 16));
    for (size_t i = len; i < len + pad_value; i++) {
        data[i] = pad_value;
    }
    return len + pad_value;
}

/* Function to remove PKCS#7 padding */
size_t unpad_data(u1byte *data, size_t len)
{
    if (len == 0 || len % 16 != 0) {
        return len; /* Invalid, return as-is */
    }
    
    u1byte pad_value = data[len - 1];
    if (pad_value > 16 || pad_value == 0) {
        return len; /* Invalid padding */
    }
    
    /* Verify padding */
    for (size_t i = len - pad_value; i < len; i++) {
        if (data[i] != pad_value) {
            return len; /* Invalid padding */
        }
    }
    
    return len - pad_value;
}

int main(int argc, char *argv[])
{
    int encrypt_mode = 1; /* 1 = encrypt, 0 = decrypt */
    const char *input_file = NULL;
    const char *output_file = NULL;
    const char *key_string = NULL;
    const char *key_file = NULL;
    
    u1byte key_buffer[32]; /* Max 256 bits */
    int key_len = 0;
    FILE *in_fp = NULL, *out_fp = NULL;
    int error = 0;
    
#ifdef _WIN32
    /* Set binary mode for Windows */
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    
    /* Parse command line arguments */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-e") == 0) {
            encrypt_mode = 1;
        } else if (strcmp(argv[i], "-d") == 0) {
            encrypt_mode = 0;
        } else if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            input_file = argv[++i];
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            output_file = argv[++i];
        } else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc) {
            key_string = argv[++i];
        } else if (strcmp(argv[i], "-kf") == 0 && i + 1 < argc) {
            key_file = argv[++i];
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Неизвестная опция: %s\n", argv[i]);
            print_usage(argv[0]);
            return 1;
        }
    }
    
    /* Validate required arguments */
    if (!input_file || !output_file) {
        fprintf(stderr, "Ошибка: требуется указать входной и выходной файлы\n\n");
        print_usage(argv[0]);
        return 1;
    }
    
    if (!key_string && !key_file) {
        fprintf(stderr, "Ошибка: требуется указать ключ (опция -k или -kf)\n\n");
        print_usage(argv[0]);
        return 1;
    }
    
    /* Load key */
    if (key_file) {
        key_len = read_key_from_file(key_file, key_buffer, sizeof(key_buffer));
        if (key_len == 0) {
            return 1;
        }
    } else {
        key_len = parse_hex_key(key_string, key_buffer, sizeof(key_buffer));
        if (key_len == 0) {
            fprintf(stderr, "Ошибка: неверный формат hex-ключа\n");
            fprintf(stderr, "Ключ должен быть представлен в виде hex-строки (например: 00112233...)\n");
            fprintf(stderr, "Длина должна быть 32 символа (16 байт), 48 символов (24 байта) или 64 символа (32 байта)\n");
            return 1;
        }
    }
    
    /* Validate key length */
    if (key_len != 16 && key_len != 24 && key_len != 32) {
        fprintf(stderr, "Ошибка: неверный размер ключа (%d байт)\n", key_len);
        fprintf(stderr, "Размер ключа должен быть 16, 24 или 32 байта\n");
        return 1;
    }
    
    /* Prepare key for encryption - convert to u4byte array */
    u4byte in_key_array[8] = {0}; /* Max 256 bits = 8 * 32 bits */
    memcpy(in_key_array, key_buffer, key_len);
    set_key(in_key_array, key_len * 8);
    
    fprintf(stderr, "%s файла '%s' -> '%s'...\n", 
            encrypt_mode ? "Шифрование" : "Дешифрование", 
            input_file, output_file);
    fprintf(stderr, "Размер ключа: %d байт (%d бит)\n", key_len, key_len * 8);
    
    /* Open files */
    in_fp = fopen(input_file, "rb");
    if (!in_fp) {
        fprintf(stderr, "Ошибка: не удалось открыть входной файл '%s': %s\n", 
                input_file, strerror(errno));
        return 1;
    }
    
    out_fp = fopen(output_file, "wb");
    if (!out_fp) {
        fprintf(stderr, "Ошибка: не удалось открыть выходной файл '%s': %s\n", 
                output_file, strerror(errno));
        fclose(in_fp);
        return 1;
    }
    
    if (encrypt_mode) {
        /* Encryption mode */
        u1byte buffer[16];
        u1byte padded_buffer[16];
        size_t bytes_read;
        size_t total_bytes = 0;
        int last_block = 0;
        size_t file_size;
        
        /* Get file size */
        fseek(in_fp, 0, SEEK_END);
        file_size = ftell(in_fp);
        fseek(in_fp, 0, SEEK_SET);
        
        /* Process file in 16-byte blocks */
        while (!last_block) {
            bytes_read = fread(buffer, 1, 16, in_fp);
            total_bytes += bytes_read;
            
            if (bytes_read < 16) {
                /* Last block - need padding */
                last_block = 1;
                memcpy(padded_buffer, buffer, bytes_read);
                pad_data(padded_buffer, bytes_read);
                memcpy(buffer, padded_buffer, 16);
            }
            
            /* Convert to u4byte blocks */
            u4byte in_blk_local[4] = {0};
            u4byte out_blk_local[4] = {0};
            memcpy(in_blk_local, buffer, 16);
            encrypt(in_blk_local, out_blk_local);
            
            /* Write encrypted block */
            if (fwrite(out_blk_local, 16, 1, out_fp) != 1) {
                fprintf(stderr, "Ошибка записи в выходной файл\n");
                error = 1;
                break;
            }
        }
        
        fprintf(stderr, "Зашифровано %zu байт (%zu блоков)\n", 
                file_size, (file_size + 15) / 16);
    } else {
        /* Decryption mode */
        u1byte buffer[16];
        size_t bytes_read;
        size_t total_bytes = 0;
        u1byte prev_block[16];
        int have_prev_block = 0;
        size_t file_size;
        
        /* Get file size to check if we have at least one block */
        fseek(in_fp, 0, SEEK_END);
        file_size = ftell(in_fp);
        fseek(in_fp, 0, SEEK_SET);
        
        if (file_size == 0) {
            fprintf(stderr, "Ошибка: входной файл пуст\n");
            error = 1;
        } else if (file_size % 16 != 0) {
            fprintf(stderr, "Ошибка: размер входного файла должен быть кратен 16 байтам\n");
            error = 1;
        } else {
            /* Process all blocks */
            while (!error) {
                bytes_read = fread(buffer, 1, 16, in_fp);
                
                if (bytes_read == 0) {
                    /* EOF - process last block if we have one */
                    if (have_prev_block) {
                        u4byte in_blk_local[4] = {0};
                        u4byte out_blk_local[4] = {0};
                        memcpy(in_blk_local, prev_block, 16);
                        decrypt(in_blk_local, out_blk_local);
                        
                        /* Remove padding */
                        size_t unpadded_len = unpad_data((u1byte *)out_blk_local, 16);
                        
                        if (fwrite(out_blk_local, unpadded_len, 1, out_fp) != 1) {
                            fprintf(stderr, "Ошибка записи в выходной файл\n");
                            error = 1;
                        } else {
                            total_bytes += unpadded_len;
                        }
                    }
                    break;
                }
                
                if (bytes_read != 16) {
                    fprintf(stderr, "Ошибка: неполный блок при чтении файла\n");
                    error = 1;
                    break;
                }
                
                /* If we have a previous block, decrypt and write it */
                if (have_prev_block) {
                    u4byte in_blk_local[4] = {0};
                    u4byte out_blk_local[4] = {0};
                    memcpy(in_blk_local, prev_block, 16);
                    decrypt(in_blk_local, out_blk_local);
                    
                    if (fwrite(out_blk_local, 16, 1, out_fp) != 1) {
                        fprintf(stderr, "Ошибка записи в выходной файл\n");
                        error = 1;
                        break;
                    }
                    total_bytes += 16;
                }
                
                /* Save current block for next iteration */
                memcpy(prev_block, buffer, 16);
                have_prev_block = 1;
            }
            
            if (!error) {
                fprintf(stderr, "Расшифровано %zu байт (%zu блоков)\n", 
                        total_bytes, file_size / 16);
            }
        }
    }
    
    fclose(in_fp);
    fclose(out_fp);
    
    if (error) {
        /* Remove output file on error */
        remove(output_file);
        return 1;
    }
    
    fprintf(stderr, "Готово!\n");
    return 0;
}

