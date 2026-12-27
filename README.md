# فريق الفحص (Fareeq Al-Fahs)

A local, defensive security checker for Windows 10/11, with an Arabic interface. No account, no cloud.

برنامج ويندوز للفحص الدفاعي، يشتغل ويحفظ كل شي على جهازك.

- **فحص موقع تملكه:** بعد إثبات الملكية. كشف فقط، بدون استغلال ولا تخمين كلمات مرور ولا ضغط.
- **فحص الجهاز:** التشغيل التلقائي والاتصالات والإعدادات وعلامات التحكم عن بعد، وتنظيف بموافقتك مع حجر واسترجاع.
- **فحص الملفات:** البصمة وMicrosoft Defender ومؤشرات البرمجيات الخبيثة، بدون تشغيل الملف ولا رفعه.
- **فحص مشروع:** أسرار وأنماط خطرة ومكتبات فيها ثغرات.

**Use it only on computers, files and sites you own or are allowed to test.**

## Install
Download `FareeqFahs-Setup.exe` from Releases. The installer is **not code-signed**, so Windows SmartScreen says "Windows protected your PC" and shows an unknown publisher. Check the file first:

```
certutil -hashfile FareeqFahs-Setup.exe SHA256
gh attestation verify FareeqFahs-Setup.exe --repo n70v-net/tool-gradpro
```
The attestation shows the file was built by this repository's workflow. It is not a Windows signature and does not remove the warning. Then "More info" → "Run anyway".

## Limits
It does not replace your antivirus. It cannot see kernel-level or advanced implants. "Nothing found" never means safe.

## Build
`./build.sh` (Linux, or Git Bash on Windows) with Go and NSIS. Tests: `python -X utf8 -m unittest discover -s tests`.

## Adding a check
Each rule is a small JSON entry with what it looks for, why, the fix, and a matching and a non-matching sample (app/rules*, app/rules-host, app/rules-file). A rule that fails its samples is not used. Pull requests may add detection rules only.
