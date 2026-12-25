import base64, random, os, json, html
OUT = os.path.dirname(os.path.abspath(__file__))
SITE = 'https://clatra.oddbench.org'
REPO = 'https://github.com/oddbench-org/clatra'
rnd = random.Random(7)
def cipher(n):
    return base64.urlsafe_b64encode(bytes(rnd.randrange(256) for _ in range(n))).decode().rstrip('=')

T = {
 'en': dict(
  path='/', other='ru', other_path='/ru/', other_label='Русский', locale='en_US',
  title='Clatra: encrypted storage for any synced folder',
  desc='Clatra encrypts your files on your device before any cloud sync service stores them, and notices if they are changed, rolled back or swapped. Open source, in Rust.',
  skip='Skip to content',
  h1='Encrypt your files before any cloud sees them.',
  lede='Clatra turns a folder synced by Dropbox, iCloud Drive, OneDrive, Google Drive or Nextcloud into encrypted storage. The service keeps the files but cannot read their contents or names, and Clatra notices if a file you have already opened on a device is later changed, rolled back or swapped.',
  cta='View the source on GitHub', cta2=None,
  status='Clatra is in early development. Nothing has been released yet, the storage format may still change, and it has not had a security audit.',
  caption='One folder, two views', col1='On your device', col2='What the sync service stores',
  rows=[('Taxes 2026.pdf',24),('Passport.jpg',18),('Notes',16),('Notes/Ideas.md',21),('Family photos',22)],
  does='What Clatra is built to do',
  features=[
   ('Works with the folder you already sync','Any service that keeps a folder in sync will do, and so will a network share or a USB drive. Each of your files is encrypted on its own, so the sync client uploads only what changed.'),
   ('Hides names as well as contents','File and folder names are encrypted along with the data. With padding turned on, exact file sizes are hidden too.'),
   ('Notices tampering and rollbacks','Every file is signed, and each device remembers which versions it has seen. If the service returns a version older than one this device has seen, swaps two files or changes a single byte, Clatra raises an alarm and refuses to open the file. A new device has no such memory yet, and files that are deleted or held back do not raise an alarm. The same happens if a file is edited on two devices before they sync: you see what is in the folder and decide whether to accept it.'),
   ('Shares without a server (planned)','Everyone gets a role: viewers read, editors write, admins let people in and shut them out, and the owner names the admins. Whoever wants to join leaves a request in the shared folder, and they and an admin compare fingerprints, by QR code, by a link sent in a messenger or as 15 words read aloud. Each member has their own password. Key exchange combines ML-KEM-768 with X25519, so an attacker has to break both, and ML-KEM is designed to withstand quantum computers.'),
   ('Closes new files to removed members (planned)','When a member is removed, everyone who stays gets a new key. The contents of whatever is written afterwards, on devices that have received the removal, are closed to them, though they can still read file and folder names if they can get at the folder, so stop sharing it with them too. What they wrote before stays valid; what turns up from them later is not used unless somebody who stays takes it over. Files written earlier stay readable to them until they are re-encrypted, which the command line tool does. Nothing takes back what they have already copied.'),
   ('Survives a power cut','Changes go through a local journal. An interrupted write does not leave a file that looks valid but is not.'),
   ('Sends nothing anywhere','Clatra has no servers of its own: no accounts, no telemetry, no update checks. Your sync client does the syncing.'),
  ],
  crypto='Cryptography',
  crypto_rows=[('File contents','XChaCha20-Poly1305'),('File names','AES-256-SIV'),('Passwords','Argon2id'),('Key derivation','HKDF-SHA-512'),('Key exchange','X-Wing: ML-KEM-768 with X25519'),('Signatures','ML-DSA-65 and Ed25519, both required')],
  crypto_head=('Purpose','Algorithm'),
  crypto_note='Clatra implements no cryptographic algorithms of its own. It builds on the <a href="https://github.com/RustCrypto">RustCrypto</a> libraries, and the format comes with test vectors so that anyone can check another implementation against it.',
  limits='What it does not protect against',
  limit_items=['Malware on a device while your files are unlocked.',
   'Seeing how many files and folders there are, and how they are probably nested.',
   'Seeing file sizes (only approximate ones with padding on), the length of names, when and how often each file changes, and which member wrote it.',
   'The service deleting files or holding them back. Keep a backup.',
   'A forgotten password with no recovery key. There is no reset. Clatra makes a recovery key together with the storage: keep it somewhere safe. Whoever has it owns the storage, and without it nobody can ever be made an admin or stop being one. Only admins can invite and remove people.',
   'Someone who knows your old password and can reach the folder. Changing the password does not shut them out; moving the files to a new storage does.'],
  road='Where it stands',
  road_items=[('Storage format and core libraries','being built now'),('Command line app','being built now'),('Desktop apps for Windows, macOS and Linux','planned'),('Apps for iOS and Android','planned')],
  road_note='To hear about the first release, watch the repository on GitHub.',
  footer_licence='Open source. The format and storage libraries are licensed under Apache-2.0, the apps under GPL-3.0.',
  footer_name='<i lang="la">Clatra</i> is Latin for “lattice”: the post-quantum algorithms it uses for sharing are built on lattices.',
  donate='Support the project',
  donate_text='Clatra has no ads and no tracking. If you would like to help it along, you can donate. Compare an address with the one in the README on GitHub before sending.',
  donate_eth='USDT or USDC, ERC-20 on Ethereum only',
  trademarks='Dropbox, iCloud Drive, OneDrive, Google Drive and Nextcloud are trademarks of their owners. Clatra is not affiliated with them.',
  lang_label='Language',
 ),
 'ru': dict(
  path='/ru/', other='en', other_path='/', other_label='English', locale='ru_RU',
  title='Clatra: шифрование файлов в любой синхронизируемой папке',
  desc='Clatra шифрует файлы на вашем устройстве до того, как их получит сервис синхронизации, и замечает, если их изменили, откатили или подменили. Открытый код, Rust.',
  skip='Перейти к содержанию',
  h1='Шифруйте файлы до того, как их увидит облако.',
  lede='Clatra превращает папку, которую синхронизирует Dropbox, iCloud Drive, OneDrive, Google Диск, Яндекс Диск или Nextcloud, в зашифрованное хранилище. Сервис хранит файлы, но не может прочитать ни содержимое, ни имена, а Clatra замечает, если файл, который вы уже открывали на этом устройстве, потом изменят, откатят или подменят.',
  cta='Открыть код на GitHub', cta2=None,
  status='Clatra на ранней стадии разработки. Выпусков ещё не было, формат хранилища может измениться, аудита безопасности не было.',
  caption='Одна папка с двух сторон', col1='На вашем устройстве', col2='Что хранит сервис синхронизации',
  rows=[('Налоги 2026.pdf',24),('Паспорт.jpg',18),('Заметки',16),('Заметки/Идеи.md',21),('Семейные фото',22)],
  does='Что будет уметь Clatra',
  features=[
   ('Работает с папкой, которую вы уже синхронизируете','Подойдёт любой сервис, который синхронизирует папку, а также сетевой диск или флешка. Каждый ваш файл шифруется отдельно, поэтому клиент синхронизации отправляет только изменившиеся файлы.'),
   ('Скрывает имена, а не только содержимое','Имена файлов и папок шифруются вместе с данными. Если включить дополнение файлов, скрыт и их точный размер.'),
   ('Замечает подмену и откат','Каждый файл подписан, и каждое устройство запоминает, какие версии видело. Если сервис вернёт версию старее уже виденной, поменяет местами два файла или изменит хотя бы байт, Clatra сообщит об этом и не откроет файл. У нового устройства такой памяти ещё нет, а об удалённых или придержанных файлах тревоги не будет. То же будет, если изменить файл на двух устройствах до синхронизации: вы посмотрите, что лежит в папке, и решите, принять ли это.'),
   ('Даёт общий доступ без сервера (в планах)','У каждого своя роль: читатель читает, редактор пишет, администратор принимает и удаляет людей, а владелец назначает администраторов. Кто хочет присоединиться, оставляет запрос в общей папке и сверяет отпечатки с администратором: QR-кодом, ссылкой в мессенджере или 15 словами вслух. У каждого участника свой пароль. Обмен ключами сочетает ML-KEM-768 и X25519, поэтому взломать нужно оба алгоритма, а ML-KEM рассчитан на стойкость к квантовому компьютеру.'),
   ('Закрывает новые файлы для удалённых участников (в планах)','Когда участника удаляют, все остальные получают новый ключ. Содержимое всего, что позже записано на устройствах, до которых дошло удаление, ему недоступно. Но имена файлов и папок он сможет читать, если у него остался доступ к самой папке, поэтому закройте ему и её. Записанное им раньше остаётся в силе, а то, что появится от него позже, само не принимается: решает тот, кто остался. Файлы, записанные раньше, остаются ему доступны, пока их не перешифруют, а утилита командной строки это умеет. Уже скопированное вернуть нельзя.'),
   ('Переживает отключение питания','Изменения проходят через локальный журнал. Прерванная запись не оставит файла, который выглядит целым, но повреждён.'),
   ('Ничего никуда не отправляет','У Clatra нет своих серверов: ни учётных записей, ни телеметрии, ни проверки обновлений. Файлы по-прежнему синхронизирует ваш облачный клиент.'),
  ],
  crypto='Криптография',
  crypto_rows=[('Содержимое файлов','XChaCha20-Poly1305'),('Имена файлов','AES-256-SIV'),('Пароли','Argon2id'),('Выработка ключей','HKDF-SHA-512'),('Обмен ключами','X-Wing: ML-KEM-768 и X25519'),('Подписи','ML-DSA-65 и Ed25519, обе обязательны')],
  crypto_head=('Назначение','Алгоритм'),
  crypto_note='Clatra не реализует собственных криптографических алгоритмов. Она использует библиотеки <a href="https://github.com/RustCrypto">RustCrypto</a>, а к формату прилагаются тестовые векторы, чтобы любой мог проверить по ним другую реализацию.',
  limits='От чего Clatra не защищает',
  limit_items=['От вредоносных программ на устройстве, пока файлы открыты.',
   'От подсчёта файлов и папок и догадок о том, как они вложены.',
   'От наблюдения за размерами файлов (с дополнением — приблизительными), длиной имён, временем и частотой изменений и за тем, кто из участников записал файл.',
   'От удаления или придерживания файлов самим сервисом. Делайте резервную копию.',
   'От забытого пароля без ключа восстановления. Сбросить пароль нельзя. Clatra создаёт ключ восстановления вместе с хранилищем: сохраните его в надёжном месте. У кого этот ключ, тот и владелец, а без него нельзя ни назначить администратора, ни снять его. Приглашать и удалять людей могут только администраторы.',
   'От того, кто знает ваш старый пароль и имеет доступ к папке. Смена пароля его не остановит, поможет только перенос файлов в новое хранилище.'],
  road='На каком этапе проект',
  road_items=[('Формат хранилища и основные библиотеки','сейчас в работе'),('Утилита командной строки','сейчас в работе'),('Приложения для Windows, macOS и Linux','в планах'),('Приложения для iOS и Android','в планах')],
  road_note='Чтобы узнать о первом выпуске, следите за репозиторием на GitHub.',
  footer_licence='Открытый код. Библиотеки формата и хранилища распространяются по лицензии Apache-2.0, приложения — по GPL-3.0.',
  footer_name='<i lang="la">Clatra</i> с латыни значит «решётка»: постквантовые алгоритмы, которыми она пользуется для общего доступа, построены на решётках.',
  donate='Поддержать проект',
  donate_text='В Clatra нет рекламы и слежки. Если хотите помочь проекту, можно отправить донат. Перед отправкой сверьте адрес с указанным в README на GitHub.',
  donate_eth='USDT или USDC, ERC-20, только сеть Ethereum',
  trademarks='Dropbox, iCloud Drive, OneDrive, Google Диск, Яндекс Диск и Nextcloud — товарные знаки их владельцев. Clatra с ними не связана.',
  lang_label='Язык',
 ),
}

def page(lang):
    t = T[lang]; e = html.escape
    up = '' if lang == 'en' else '../'
    url = SITE + t['path']
    def lang_link(code):
        if code == lang:
            return f'<a href="./" aria-current="page" lang="{code}">{code.upper()}</a>'
        href = '../' if lang != 'en' else f'{code}/'
        return f'<a href="{href}" hreflang="{code}" lang="{code}">{code.upper()}</a>'
    langs = f'{lang_link("en")} <span aria-hidden="true">/</span> {lang_link("ru")}'
    rows = '\n'.join(
        f'          <tr><td>{e(p)}</td><td><code data-plain="{e(p.split("/")[-1])}">{cipher(n)}</code></td></tr>'
        for p, n in t['rows'])
    feats = '\n'.join(f'        <div>\n          <dt>{e(a)}</dt>\n          <dd>{e(b)}</dd>\n        </div>' for a, b in t['features'])
    crypto = '\n'.join(f'          <tr><th scope="row">{e(a)}</th><td>{e(b)}</td></tr>' for a, b in t['crypto_rows'])
    limits = '\n'.join(f'        <li>{e(x)}</li>' for x in t['limit_items'])
    now = ' class="now"'
    # The QR files were made once with the `qrcode` package (SVG path, error correction M).
    wallets = [(t['donate_eth'], '0x0112Ae671493cA16DBE21B71FC9f3Eb173D786f2', 'qr-eth.svg'),
               ('Bitcoin', 'bc1qedjx3xmrk6qmv8jvqz473asnx0g3amkct2gshd', 'qr-btc.svg'),
               ('Monero', '894pA3Ddjd3jbrxsqszxiCWi2a4KBPuNs6UDYqfmKcmodDQEJJLGCbKABphz6fHXxaApfVAgekX3N9GKnF3rN7eGTv1RrcM', 'qr-xmr.svg')]
    donate = '\n'.join(f'        <div><dt>{e(n)}</dt><dd><img src="{up}{q}" width="132" height="132" alt="QR"><code>{a}</code></dd></div>' for n, a, q in wallets)
    road = '\n'.join(f'        <li{now if i < 2 else ""}><span>{e(a)}</span> <em>{e(b)}</em></li>' for i, (a, b) in enumerate(t['road_items']))
    ld = {
        "@context": "https://schema.org", "@type": "SoftwareApplication",
        "name": "Clatra", "url": url, "description": t['desc'], "inLanguage": lang,
        "applicationCategory": "SecurityApplication",
        "codeRepository": REPO, "programmingLanguage": "Rust",
    }
    return f'''<!DOCTYPE html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{e(t['title'])}</title>
  <meta name="description" content="{e(t['desc'])}">
  <link rel="canonical" href="{url}">
  <link rel="alternate" hreflang="en" href="{SITE}/">
  <link rel="alternate" hreflang="ru" href="{SITE}/ru/">
  <link rel="alternate" hreflang="x-default" href="{SITE}/">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="Clatra">
  <meta property="og:title" content="{e(t['title'])}">
  <meta property="og:description" content="{e(t['desc'])}">
  <meta property="og:url" content="{url}">
  <meta property="og:locale" content="{t['locale']}">
  <meta property="og:image" content="{SITE}/og.png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="theme-color" content="#eef2f4">
  <link rel="icon" href="{up}favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="{up}style.css">
  <script type="application/ld+json">{json.dumps(ld, ensure_ascii=False)}</script>
  <script src="{up}cipher.js" defer></script>
</head>
<body>
  <a class="skip" href="#main">{e(t['skip'])}</a>
  <header class="bar">
    <a class="mark" href="{up or './'}" aria-label="Clatra"><img src="{up}favicon.svg" alt="" width="28" height="28"><span>Clatra</span></a>
    <div class="links">
      <nav class="langs" aria-label="{e(t['lang_label'])}">{langs}</nav>
      <a href="{REPO}">GitHub</a>
    </div>
  </header>
  <main id="main">
    <section class="hero">
      <div class="pitch">
        <h1>{e(t['h1'])}</h1>
        <p class="lede">{e(t['lede'])}</p>
        <p class="actions"><a class="button" href="{REPO}">{e(t['cta'])}</a></p>
        <p class="status" role="note">{e(t['status'])}</p>
      </div>
      <figure class="views">
        <table>
          <caption>{e(t['caption'])}</caption>
          <thead><tr><th scope="col">{e(t['col1'])}</th><th scope="col">{e(t['col2'])}</th></tr></thead>
          <tbody>
{rows}
          </tbody>
        </table>
      </figure>
    </section>
    <section class="does" aria-labelledby="does">
      <h2 id="does">{e(t['does'])}</h2>
      <dl>
{feats}
      </dl>
    </section>
    <section class="crypto" aria-labelledby="crypto">
      <h2 id="crypto">{e(t['crypto'])}</h2>
      <table>
        <thead><tr><th scope="col">{e(t['crypto_head'][0])}</th><th scope="col">{e(t['crypto_head'][1])}</th></tr></thead>
        <tbody>
{crypto}
        </tbody>
      </table>
      <p>{t['crypto_note']}</p>
    </section>
    <section class="limits" aria-labelledby="limits">
      <h2 id="limits">{e(t['limits'])}</h2>
      <ul>
{limits}
      </ul>
    </section>
    <section class="road" aria-labelledby="road">
      <h2 id="road">{e(t['road'])}</h2>
      <ol>
{road}
      </ol>
      <p><a href="{REPO}">{e(t['road_note'])}</a></p>
    </section>
    <section class="donate" aria-labelledby="donate">
      <h2 id="donate">{e(t['donate'])}</h2>
      <p>{e(t['donate_text'])}</p>
      <p><a href="https://ko-fi.com/W7W51Y1N6Q">Ko-fi</a></p>
      <dl>
{donate}
      </dl>
    </section>
  </main>
  <footer>
    <p>{e(t['footer_licence'])} <a href="{REPO}">github.com/oddbench-org/clatra</a></p>
    <p>{t['footer_name']}</p>
    <p>{e(t['trademarks'])}</p>
  </footer>
</body>
</html>
'''

os.makedirs(OUT + '/ru', exist_ok=True)
open(OUT + '/index.html', 'w').write(page('en'))
open(OUT + '/ru/index.html', 'w').write(page('ru'))
