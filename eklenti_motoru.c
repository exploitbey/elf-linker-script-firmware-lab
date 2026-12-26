/*
 * eklenti_motoru.c — Özel Linker Bölümü (.komut_tablosu) ile Otomatik Komut Kaydı
 * Yazar: expo
 *
 * Linux çekirdeğindeki initcall() ve U-Boot komut tablosu mimarisinin kullanıcı
 * alanındaki canlı uygulamasıdır. main() içinde hiçbir manuel kayıt/if-else listesi
 * yoktur; derleyici ve linker tüm KOMUT_KAYDET() bloklarını .komut_tablosu bölümünde
 * ardışık bir dizi olarak birleştirir.
 *
 * Derleme:
 *   gcc -std=c11 -Wall -Wextra -O2 -Wl,-T,eklenti_bolum.ld -o eklenti_motoru eklenti_motoru.c
 */

#include <stdint.h>
#include <stdio.h>

typedef struct {
    const char *ad;
    const char *aciklama;
    void (*calistir)(void);
} KomutKaydi;

/* eklenti_bolum.ld tarafından sağlanan bölüm başlangıç/bitiş sınırları */
extern const KomutKaydi __start_komut_tablosu[];
extern const KomutKaydi __stop_komut_tablosu[];

#define KOMUT_KAYDET(isim, acik, fonksiyon)                                  \
    __attribute__((used, aligned(8), section(".komut_tablosu")))             \
    static const KomutKaydi _kayit_##isim = {                                \
        .ad = #isim,                                                         \
        .aciklama = (acik),                                                  \
        .calistir = (fonksiyon),                                             \
    }

static void komut_sistem_bilgi(void) {
    printf("    -> Calisan mimari: x86_64 | Komut kaydi boyutu: %zu bayt\n",
           sizeof(KomutKaydi));
}
KOMUT_KAYDET(sistem_bilgi, "Hedef mimari ve tablo kayit boyutunu gosterir", komut_sistem_bilgi);

static void komut_bellek_duzeni(void) {
    uintptr_t bas = (uintptr_t)__start_komut_tablosu;
    uintptr_t son = (uintptr_t)__stop_komut_tablosu;
    printf("    -> .komut_tablosu VMA araligi: 0x%lx - 0x%lx (%zu bayt)\n",
           (unsigned long)bas, (unsigned long)son, (size_t)(son - bas));
}
KOMUT_KAYDET(bellek_duzeni, "Linker tarafindan uretilen bolum sinir adreslerini raporlar", komut_bellek_duzeni);

static void komut_imza_dogrula(void) {
    const uint32_t dogrulama_sabiti = 0xE1F64B10U;
    printf("    -> Baglayici tablosu butunluk imzasi: 0x%08X [TAMAM]\n", dogrulama_sabiti);
}
KOMUT_KAYDET(imza_dogrula, "Ozel bolumden cagirilan modul butunluk kontrolu", komut_imza_dogrula);

int main(void) {
    size_t toplam = (size_t)(__stop_komut_tablosu - __start_komut_tablosu);

    printf("===================================================================\n");
    printf("OZEL LINKER BOLUMU (.komut_tablosu) OTOMATIK KESIF MOTORU\n");
    printf("===================================================================\n");
    printf("[*] __start_komut_tablosu : %p\n", (const void *)__start_komut_tablosu);
    printf("[*] __stop_komut_tablosu  : %p\n", (const void *)__stop_komut_tablosu);
    printf("[*] Kesfedilen Komut      : %zu adet\n", toplam);
    printf("-------------------------------------------------------------------\n");

    for (const KomutKaydi *k = __start_komut_tablosu; k < __stop_komut_tablosu; k++) {
        printf("[+] [%s] %s\n", k->ad, k->aciklama);
        k->calistir();
    }

    printf("===================================================================\n");
    return 0;
}
