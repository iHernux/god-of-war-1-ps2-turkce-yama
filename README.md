# God of War (2005) · PS2 Türkçe Yama (PC & Android)

PlayStation 2 **`God of War (USA)`** (`SCUS-97399`, CRC `D6385328`, Redump DVD-9 `8.522.792.960` bayt) için **PC (PCSX2)** ve **Android (ARMSX2 / NetherSX2 / AetherSX2)** uyumlu tam Türkçe yama ve ses-tetikli oyun içi altyazı (`.pnach`) paketi.

> **Yasal Uyarı:** Bu depo ve yayın paketleri hiçbir telifli oyun dosyası (`ISO`, `WAD`, `PSS`, `ELF`, `BIOS`) içermez. Yamayı yalnızca kendi yasal `God of War (USA)` (`SCUS-97399`) disk yedeğinize uygulayın.

## Neler Var?

- **%100 Türkçe oyun içi metinler:** `2.067` ana metin/bilgi/yardım kaydı, `176` HUD etiketi ve `107` ana menü/ayar etiketi.
- **Özel Türkçe bitmap font:** `Windows-1254` tabanlı (`Ç ç Ğ ğ İ ı Ö ö Ş ş Ü ü Â â`) PS2 font atlası (`translations/trfont/`).
- **37 ara sahne (`.PSS`) altyazısı:** Kayıpsız PCM ses korunarak videolara gömülü, zamanlama/satır temizliğinden geçmiş Türkçe altyazılar.
- **61 oyun içi ses-tetikli altyazı (`.pnach`):** Gerçek zamanlı `.VAG/SBK` konuşmalarını (`63` `SND_*` eşleşmesi) yakalayan MIPS R5900 kancası (`SCUS-97399_D6385328.pnach`). 6 koruma katmanı (`Sound_Attach` kontrolü, tek-sefer kilidi, aktif aynı-ID dedup, yerel mesaj `< 4000` ve modal koruması, slot geri kazanımı ve `FindMsg` Save State koruması) gerçek MIPS VM üzerinde test edilmiştir.

## Doğrulama (SHA-256)

| Dosya | Boyut | SHA-256 |
| --- | --- | --- |
| Orijinal `God of War (USA).iso` (`SCUS-97399`) | `8.522.792.960` bayt | `0a41e19fae36ec8bd1f2a36d4ea42f120f525973d19b6d548eae792d1a15a338` |
| Yamalı `God of War (USA) [TR].iso` | `8.522.792.960` bayt | `c2dc32b26c51f145e672938012762300eb2b55199510e8aae1c69968b3614291` |
| `gow1_scus97399_tr_v1.0.xdelta` | `900.192.004` bayt (~859 MB) | `30a98a55f8414383a04896c2cc7415f55bce92cd29716ee9d4552ed1e19c7a9c` |
| `SCUS-97399_D6385328.pnach` | `13.560` bayt | `4453cad3ecfc729c54f4952669c0a55f689210fdf57263372db2b24a2e9779b1` |

## 1 Dakikalık Kurulum

[Releases (`v1.0.0`)](https://github.com/iHernux/gow1-ps2-turkce-yama/releases/tag/v1.0.0) sayfasından **`gow1_scus97399_tr_v1.0.xdelta`** ve **`SCUS-97399_D6385328.pnach`** dosyalarını indirin.

### Android (ARMSX2 / NetherSX2 / AetherSX2)

1. Google Play'den **UniPatcher** uygulamasını açın:
   - **Yama dosyası:** `gow1_scus97399_tr_v1.0.xdelta`
   - **ROM/ISO dosyası:** Orijinal `God of War (USA).iso` (`SCUS-97399`)
   - Çıktı olarak `God of War (USA) [TR].iso` oluşturun.
2. Emülatörde oyun ayarlarından **`SCUS-97399_D6385328.pnach`** dosyasını yama/hile olarak ekleyin ve etkinleştirin. *(Aynı oyunda eski `.pnach` kopyası varsa kaldırın.)*
3. **16:9 geniş ekran kullanıyorsanız** oyun içi ayarlardan *Widescreen* seçeneğini **kapalı**, emülatörün *Widescreen Patch* seçeneğini **açık** tutun.
4. Oyunu **soğuk (sıfırdan) başlatın** — eski *Save State* kullanmayın (normal Hafıza Kartı kayıtları uyumludur).

### PC (PCSX2)

1. **Delta Patcher** (veya `xdelta3`) ile `gow1_scus97399_tr_v1.0.xdelta` dosyasını orijinal `God of War (USA).iso` imajına uygulayın.
2. `SCUS-97399_D6385328.pnach` dosyasını PCSX2 **`cheats/`** klasörüne kopyalayın.
3. Oyun özelliklerinde **Cheats / Patches** seçeneğini etkinleştirip oyunu **soğuk başlatın**.

## Test Durumu

- **Canlı cihaz doğrulaması:** Galaxy A55 (`ARMSX2`) üzerinde Pandora Tapınağı / Zırhlı Minotaur (~%65–70) bölümüne kadar canlı oynanıp doğrulandı.
- **Kriptografik doğrulama:** Üretilen `.xdelta` dosyası kaynak ISO üzerinde akış olarak çözülüp (`xdelta3 -d -c`) yamalı ISO ile SHA-256 bazında **birebir** eşleştirildi.

## Depo Yapısı

- `patches/` — Oyun içi ses-tetikli altyazı `.pnach` dosyası (`SCUS-97399_D6385328.pnach`).
- `translations/` — Türkçe ana metinler, HUD/menü etiketleri (`JSON`) ve özel bitmap font atlası (`trfont/`).
- `subtitles/` — Ara sahne (`.srt`) ve oyun içi konuşma (`vag_subs_tr.json`) kaynakları.
- `tools/` — ISO/PSS/WAD/font/pnach yama ve doğrulama araçları.
- `tests/` — Birim testleri ve MIPS R5900 sanal makine (`MipsTestVM`) testleri.

## Testleri Çalıştırma

```bash
python3 -m unittest discover -s tests -v
```

*(Yerel orijinal `ISO`/`WAD`/`ELF`/`PSS` dosyalarını gerektiren entegrasyon testleri bu dosyalar mevcut değilse otomatik olarak atlanır.)*

## Teşekkür ve Katkılar (Credits)

- **Salih YILMAZ (`gowtr.dat`)** — *God of War (2005)* ara sahne (`.srt`) Türkçe altyazı çevirisi ve paketlemesi. Bu projede zamanlama, çakışma ve eksik satır temizliği yapılarak PS2 `.PSS` videolarına gömülmüştür.
- **`god_of_war_browser`** — PS2 God of War `WAD` / `FLP` yapı inceleme ve paketleme tabanı.
- **Enes (`iHernux`)** — Oyun içi metinler, menü/HUD, Türkçe bitmap font, MIPS R5900 `.pnach` ses-tetikli altyazı motoru, doğrulama testleri ve paketleme.
