# SNiBypass Android (بدون روت / No Root)

نسخه اندروید SNiBypass که **بدون روت و بدون اجازه VPN** کار می‌کند.
رابط کاربری فارسی و راست‌چین است.

An Android version of SNiBypass that works **without root and without VPN
permission**, with a Persian RTL UI.

---

## چطور کار می‌کند؟ / How it works

برنامه یک رله TCP محلی روی `127.0.0.1:40443` اجرا می‌کند. در کلاینت
V2Ray/Xray فقط آدرس را `127.0.0.1` و پورت را `40443` می‌کنی؛ رله اتصال را
به IPهای مخزن می‌فرستد و اولین `ClientHello` TLS را **تکه‌تکه** ارسال
می‌کند تا DPI نتواند نام دامنه (SNI) را بخواند. IPها مثل نسخه ویندوز
**از لینک به‌روزرسانی** می‌شوند (پیش‌فرض:
`https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt`)؛
لازم نیست دستی IP وارد کنی.

The app runs a local TCP relay on `127.0.0.1:40443`. In your V2Ray/Xray
client you only change the address to `127.0.0.1` and the port to `40443`;
the relay forwards to pool IPs and sends the first TLS `ClientHello`
**fragmented** so DPI cannot read the SNI. IPs **update from a link** like
the Windows version (default:
`https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt`) —
no manual IP entry needed. If a target accepts TCP but never answers the
handshake, the relay replays the ClientHello to the next pool IP instead
of leaving a dead connection (the "ping shows numbers but the config
never connects" case), and the dashboard/log say exactly what happened.

### روش‌ها / Methods

| روش | توضیح |
| --- | --- |
| **دستور PattNG** (پیش‌فرض) | همان دستور اثبات‌شده patterniha در PattNG: دو ماسک fragment در Xray-core با برش‌های `[0,104,1]` و بعد `[114,1]`؛ اینجا معادلش روی رله پیاده شده (برش بعد از بایت‌های ۱۰۴، ۱۰۵، ۱۱۴، ۱۱۵) و اندازه برش‌ها در تنظیمات قابل ویرایش است. |
| **تکه‌تکه TLS** | ClientHello در چند رکورد TLS بریده می‌شود و برش داخل خود نام دامنه می‌افتد. |
| **تکه‌تکه TCP** | فقط برش TCP با اندازه تنظیم‌شده. |
| **خاموش** | رله ساده بدون برش؛ برای تست و مقایسه. |

### محدودیت صادقانه / Honest limitation

روی دسکتاپ، روش‌های `mask`/`ghost` با WinDivert و دسترسی ادمین یک پکت
جعلی خارج از پنجره TCP تزریق می‌کنند. روی اندروید بدون روت، سوکت خام و
کنترل شماره توالی TCP وجود ندارد، پس **آن تزریق ممکن نیست** و این نسخه
ادعای انجامش را ندارد. تکه‌تکه‌کردن ClientHello همان کاری است که
PattNG بدون روت انجام می‌دهد (از طریق `finalmask` در هسته Xray)؛
SNI-spoofing واقعی در آن اکوسیستم هم فقط با روت ممکن است.

On desktop, `mask`/`ghost` inject an out-of-window decoy packet via
WinDivert/admin. Android without root has no raw sockets or TCP sequence
control, so that injection is impossible here and is not claimed.
ClientHello fragmentation is what PattNG does without root (via Xray-core
`finalmask`); true SNI spoofing there is root-only too.

---

## راه‌اندازی / Usage

1. برنامه را نصب و اجرا کن.
2. **مهم:** در تب «مخزن IP» دکمه «به‌روزرسانی IPها از لینک» را بزن تا
   مثل نسخه ویندوز لیست IP از لینک گرفته، IPهای کلادفلر/نامعتبر حذف،
   بقیه اسکن و سریع‌ترین‌ها ذخیره شوند. هنگام شروع رله هم اگر لیست
   نمونه‌ای یا قدیمی‌تر از ۶ ساعت باشد، خودکار به‌روزرسانی می‌شود.
   افزودن دستی IP فقط گزینه اختیاری است و با به‌روزرسانی پاک نمی‌شود.
3. در داشبورد روش «دستور PattNG» را نگه دار و «شروع» را بزن. اعلان
   برنامه یعنی رله در پس‌زمینه زنده است.
4. در کلاینت V2Ray/Xray فقط `address` را `127.0.0.1` و `port` را
   `40443` کن. `serverName` و بقیه تنظیمات TLS دست نخورد.
   **مهم (حلقه VPN):** اگر کلاینت در حالت VPN است، در تنظیمات
   per-app proxy آن، برنامه SNiBypass را مستثنا (bypass) کن؛ وگرنه
   اتصال خروجی رله هم داخل تونل VPN می‌افتد و کانفیگ وصل نمی‌شود و
   اسکن IP هم نتیجه اشتباه می‌دهد. یا کلاینت را proxy-only بگذار.
5. برای نتیجه بهتر در کانفیگ کلاینت: `fingerprint` را `unsafe` و
   `alpn` را `http/1.1` بگذار (این‌ها تنظیمات TLS خود کلاینت‌اند و از
   داخل رله قابل انجام نیستند).

1. Install and open the app.
2. **Important:** in the IP pool tab press "به‌روزرسانی IPها از لینک"
   (update IPs from link) so the list is fetched, Cloudflare/invalid
   entries are dropped, the rest are probed and the fastest are saved —
   same as Windows. Starting the relay also auto-updates when the pool is
   still samples or older than 6 hours. Manual IP entry is optional and
   survives link updates.
3. Keep the PattNG method on the dashboard and press Start.
4. In your V2Ray/Xray client change only address to `127.0.0.1` and port
   to `40443`. Do not touch `serverName` or other TLS settings.
5. For best results set `fingerprint=unsafe` and `alpn=http/1.1` in the
   client config (client-side TLS settings the relay cannot do for you).

---

## ساخت / Build

نیازمند JDK 17 و Android SDK (platform 34):

```bash
./gradlew testDebugUnitTest   # تست‌های واحد پارس SNI و برش‌ها
./gradlew assembleDebug       # خروجی: app/build/outputs/apk/debug/
```

در CI هم با GitHub Actions ساخته می‌شود؛ فایل workflow در
`.github/workflows/android.yml` همین پروژه است و هنگام پوش به ریپو باید
در `android/.github/workflows/` قرار بگیرد و بعد کاربر آن را از رابط
گیت‌هاب به `.github/workflows/android.yml` در ریشه ریپو کپی کند (اپ
گیت‌هاب اجازه نوشتن workflow ندارد).

Requires JDK 17 and Android SDK platform 34. CI builds the debug APK via
GitHub Actions; see `.github/workflows/android.yml` in this project (in
the repo it lives under `android/.github/workflows/` and must be copied to
the repo-root `.github/workflows/android.yml` via the GitHub UI, because
the GitHub App cannot write workflow files).

- `minSdk 26`، `targetSdk 34`، Kotlin + Jetpack Compose، بدون روت و
  بدون اجازه VPN؛ فقط `INTERNET` و سرویس پیش‌زمینه برای زنده نگه‌داشتن رله.

## فاز ۲ / Phase 2 (برنامه، هنوز ساخته نشده)

حالت VPN با `VpnService` و TUN برای کل ترافیک گوشی، با خاتمه TCP در
فضای کاربری (سبک smoltcp/tun2socks). آنجا هم فقط تکه‌تکه‌کردن ممکن
است، نه تزریق پکت جعلی؛ مزیتش این است که دیگر لازم نیست آدرس کانفیگ
کلاینت را عوض کنی و همه برنامه‌ها پوشش داده می‌شوند.

A `VpnService` TUN mode for whole-phone traffic with userspace TCP
termination (smoltcp/tun2socks style). Still fragmentation only, no
decoy injection; the benefit is covering all apps without editing the
client config address.

## مجوز و انتساب / License & attribution

GPL-3.0 (فایل `LICENSE`). دستور برش PattNG از پروژه
[patterniha/PattNG](https://github.com/patterniha/PattNG) (فورک v2rayNG،
GPL-3.0) گرفته شده و منطق پارس ClientHello از هسته Rust همین پروژه
(`snibypass-core`) پورت شده است.

GPL-3.0. The PattNG fragmentation recipe is from
[patterniha/PattNG](https://github.com/patterniha/PattNG); ClientHello
parsing is ported from this project's Rust core.
