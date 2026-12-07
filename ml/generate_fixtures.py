"""Generate deterministic synthetic fixture datasets for offline / demo training.

All generated URLs and email addresses use reserved documentation domains
(example.com, example.org, example.net, and *.example) or RFC 5737 test IP ranges
so no real third-party domain is targeted.

NOTE: Models trained on these fixtures are clearly labeled «Демонстрациялық деректер».
"""

from __future__ import annotations

import csv
import random
from pathlib import Path

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def generate_url_fixture(path: Path, seed: int = 42) -> int:
    rng = random.Random(seed)
    rows = []

    benign_domains = [
        f"portal{i}.example" for i in range(1, 55)
    ] + [
        f"univ{i}.example" for i in range(1, 45)
    ] + [
        f"docs{i}.example" for i in range(1, 35)
    ] + [
        f"news{i}.example" for i in range(1, 35)
    ] + [
        f"library{i}.example" for i in range(1, 30)
    ]
    benign_paths = [
        "/",
        "/about",
        "/contact",
        "/courses/2026/syllabus",
        "/articles/cybersecurity-basics",
        "/docs/getting-started",
        "/schedule",
        "/catalog/books",
        "/help/faq",
        "/profile",
        "/events/spring",
        "/research/papers",
        "/news/2026/update",
        "/student/grades",
    ]
    benign_subs = ["", "", "", "www.", "docs.", "portal.", "edu."]

    for dom in benign_domains:
        for _ in range(rng.randint(2, 4)):
            sub = rng.choice(benign_subs)
            p = rng.choice(benign_paths)
            q = f"?page={rng.randint(1, 12)}" if rng.random() < 0.25 else ""
            scheme = "https" if rng.random() < 0.92 else "http"
            url = f"{scheme}://{sub}{dom}{p}{q}"
            rows.append((url, 0))

    phish_domains = [
        f"sec-check-{i}.example" for i in range(1, 55)
    ] + [
        f"verify-acc-{i}.example" for i in range(1, 45)
    ] + [
        f"bank-alert-{i}.example" for i in range(1, 40)
    ] + [
        f"login-desk-{i}.example" for i in range(1, 35)
    ] + [
        f"xn--qauipsiz-{i}.example" for i in range(1, 20)
    ]
    phish_subs = [
        "secure.login.account.",
        "verify.update.billing.",
        "auth-check.user-session.",
        "confirm.bank-portal.kz.",
        "account-recovery.urgent.",
        "signin.security-alert.",
        "webscr.cmd-login.client.",
    ]
    phish_paths = [
        "/login/verify/account/confirm",
        "/secure/update/password/reset",
        "/auth/validate/session/token",
        "/billing/invoice/urgent/unlock",
        "/account/suspend/recover/signin",
        "//redirect/verify/wallet/confirm",
        "/cmd/webscr/security/alert",
    ]

    for dom in phish_domains:
        for _ in range(rng.randint(2, 4)):
            sub = rng.choice(phish_subs)
            p = rng.choice(phish_paths)
            port = f":{rng.choice([8080, 8443, 8888, 2082])}" if rng.random() < 0.35 else ""
            scheme = "http" if rng.random() < 0.72 else "https"
            at_part = "user@" if rng.random() < 0.12 else ""
            q = (
                f"?session={rng.randint(100000,999999)}&verify=1&token=ab{rng.randint(100,999)}xy"
                if rng.random() < 0.7
                else ""
            )
            url = f"{scheme}://{at_part}{sub}{dom}{port}{p}{q}"
            rows.append((url, 1))

    # Add RFC 5737 test IP phishing URLs (192.0.2.x, 198.51.100.x, 203.0.113.x)
    for idx in range(1, 35):
        ip = f"198.51.100.{idx}"
        port = f":{rng.choice([8080, 8000, 9090])}" if idx % 2 == 0 else ""
        p = rng.choice(phish_paths)
        rows.append((f"http://{ip}{port}{p}?id={idx*137}", 1))

    rng.shuffle(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)
    return len(rows)


def generate_email_fixture(path: Path, seed: int = 42) -> int:
    rng = random.Random(seed)
    rows = []

    benign_templates = [
        # Kazakh
        ("Дәріс кестесіндегі өзгеріс", "Сәлеметсіз бе! Келесі аптадағы ақпараттық қауіпсіздік дәрісі {room}-аудиторияда сағат {hour}:00-де өтеді. Материалдарды оқу порталынан қарай аласыз.", "kk"),
        ("Дипломдық жұмыс бойынша кездесу", "Қайырлы күн! Дипломдық жобаның {part}-тарауын талқылау үшін бейсенбі күні сағат {hour}:30-да кездесейік. Жұмыстың соңғы нұсқасын дайындап әкеліңіз.", "kk"),
        ("Кітапхана хабарламасы", "Құрметті студент! Сіз тапсырыс берген «Компьютерлік желілер» оқулығы №{room} оқу залында дайын тұр. Жұмыс күндері алып кете аласыз.", "kk"),
        ("Зертханалық жұмыс есебі", "Сәлем! №{part} зертханалық жұмыстың есебін тексердім, кестелер мен графиктер жақсы жасалған. Қорытынды бөлімін сәл толықтырсаңыз жеткілікті.", "kk"),
        ("Конференцияға шақыру", "Құрметті әріптестер! Университетімізде {day} мамыр күні жас ғалымдар конференциясы өтеді. Бағдарламамен кафедра сайтында танысуға болады.", "kk"),
        ("Топтық жоба тапсырмалары", "Барлығына сәлем! Жобаның презентация слайдтарын бөліп алдық: кіріспе мен архитектураны {room}-топ дайындайды, тестілеу нәтижелерін ертең қосамыз.", "kk"),
        # English
        ("Weekly team sync agenda", "Hi team, here is the agenda for Thursday's {hour}:00 meeting: sprint progress, documentation review, and lab test coverage for module {part}. See you in room {room}.", "en"),
        ("Course reading list for week {part}", "Hello students, please read chapters {part} and {day} before Monday's seminar. No submission is needed this week; we will discuss the case studies in class.", "en"),
        ("Project documentation updated", "Thanks for your feedback on section {part}. I revised the architecture diagram and added notes on dataset splitting and reproducibility.", "en"),
        ("Library reservation ready", "Your requested book on machine learning fundamentals is ready for pickup at Desk {room}. Hours are Monday through Friday, 9:00 to 18:00.", "en"),
        ("Seminar slides and notes", "Attached are the lecture notes from today's session on network protocols. Feel free to reply if any diagram needs clarification before Friday.", "en"),
        # Russian
        ("Расписание консультаций", "Добрый день! Консультация по курсовому проекту состоится в среду в {hour}:00 в аудитории {room}. Подготовьте вопросы по главе {part}.", "ru"),
        ("Итоги встречи команды", "Привет! Спасибо за участие во встрече. Договорились завершить оформление таблиц до {day} числа и проверить форматирование отчета.", "ru"),
        ("Материалы к практическому занятию", "Здравствуйте! Загрузил методические указания к лабораторной работе №{part}. Просьба ознакомиться с теорией до начала занятия.", "ru"),
    ]

    phish_templates = [
        # Kazakh
        ("ШҰҒЫЛ: Сіздің тіркелгіңіз бұғатталады!", "Құрметті пайдаланушы! Жүйеде рұқсатсыз кіру әрекеті анықталды. 24 сағат ішінде төмендегі сілтеме арқылы құпиясөзіңізді растамасаңыз, банк тіркелгіңіз біржола бұғатталады. Дереу растаңыз: http://verify-acc-{num}.example/login", "kk"),
        ("Банк картасы бойынша қауіпсіздік ескертуі", "Назар аударыңыз! Сіздің картаңыздан {amount} теңге көлемінде күмәнді төлем жасалмақ болды. Операцияны тоқтату үшін жеке деректеріңіз бен PIN/құпиясөзді дереу енгізіп растаңыз!", "kk"),
        ("Құттықтаймыз! Сіз {amount} теңге ұтып алдыңыз!", "Сіз арнайы ұтыс ойынының жеңімпазы атандыңыз! Сыйлықты алу үшін бүгін сағат {hour}:00-ге дейін банк деректеріңізді және растау кодын жіберіңіз.", "kk"),
        ("Пошта жәшігіңіз толып қалды — шұғыл жаңартыңыз", "Ескерту! Электрондық поштаңыздың лимиті аяқталды. Хабарламаларды жоғалтпау үшін құпиясөзді жаңартып, тіркелгіні дереу растау қажет.", "kk"),
        ("Салық берешегі туралы шұғыл хабарлама", "Сіздің атыңызға төленбеген айыппұл тіркелді. 12 сағат ішінде төлем жасап, жеке кабинетке кіріп растамасаңыз, шоттарыңыз бұғатталады!", "kk"),
        # English
        ("URGENT: Account suspended — verify immediately", "Dear customer, we detected unauthorized login attempts on your banking account. Verify your password within {hour} hours or your account will be permanently locked. Click here to confirm: http://sec-check-{num}.example/verify", "en"),
        ("Action Required: Billing payment failed #{num}", "Your recent invoice of ${amount} could not be processed. Update your credit card details and security code immediately to avoid service suspension.", "en"),
        ("Security Alert: Confirm your password now", "Unusual sign-in activity was noticed from an unrecognized device. Please confirm your identity and reset your password using our urgent verification form today.", "en"),
        ("Final Notice: Mailbox quota exceeded", "Your corporate email account will expire in 24 hours. Click the verification button immediately and enter your login credentials to retain access.", "en"),
        ("Congratulations! Claim your ${amount} reward", "You have been selected as our lucky winner #{num}! Provide your bank account number and verification code right now to claim your prize before it expires.", "en"),
        # Russian
        ("СРОЧНО: Ваша учетная запись будет заблокирована!", "Уважаемый клиент! Обнаружен подозрительный вход в ваш банковский кабинет. Немедленно подтвердите пароль и код безопасности в течение {hour} часов, иначе счет будет заморожен!", "ru"),
        ("Требуется подтверждение платежа №{num}", "С вашей карты запланировано списание {amount} руб. Для отмены срочно перейдите по ссылке и введите данные карты и одноразовый пароль.", "ru"),
        ("Предупреждение безопасности: истекает срок пароля", "Срок действия вашего корпоративного пароля истекает сегодня. Срочно обновите учетные данные, чтобы избежать блокировки доступа к почте.", "ru"),
    ]

    for idx in range(260):
        subj_t, body_t, lang = benign_templates[idx % len(benign_templates)]
        vals = {
            "room": rng.randint(101, 415),
            "hour": rng.randint(9, 17),
            "part": rng.randint(1, 6),
            "day": rng.randint(2, 28),
        }
        subj = subj_t.format(**vals)
        body = body_t.format(**vals)
        # Add mild natural variation so distinct emails do not collapse into identical hashes
        suffix = rng.choice([
            f" (Хаттама №{idx+10})" if lang == "kk" else f" (Ref #{idx+10})" if lang == "en" else f" (Заметка №{idx+10})",
            f" — {rng.choice(['Айгүл', 'Ерлан', 'Дамир', 'Әсем'])}" if lang == "kk" else f" — {rng.choice(['Alex', 'Dana', 'Sam', 'Nadia'])}" if lang == "en" else f" — {rng.choice(['Иван', 'Алия', 'Сергей'])}",
            "",
        ])
        rows.append((subj, body + suffix, 0, lang))

    for idx in range(260):
        subj_t, body_t, lang = phish_templates[idx % len(phish_templates)]
        vals = {
            "num": 1000 + idx,
            "amount": rng.choice([45000, 120000, 350000, 890, 1450, 25000]),
            "hour": rng.choice([2, 6, 12, 24]),
        }
        subj = subj_t.format(**vals)
        body = body_t.format(**vals)
        tail = f" [ID-{idx+500}]"
        rows.append((subj, body + tail, 1, lang))

    rng.shuffle(rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["subject", "body", "label", "language"])
        writer.writerows(rows)
    return len(rows)


def main() -> None:
    u_count = generate_url_fixture(FIXTURES_DIR / "urls_demo.csv")
    e_count = generate_email_fixture(FIXTURES_DIR / "emails_demo.csv")
    print(f"Generated fixtures: urls_demo.csv ({u_count} rows), emails_demo.csv ({e_count} rows)")


if __name__ == "__main__":
    main()
