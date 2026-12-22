<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="Secure API Service">
  </picture>
</p>
<!-- /logo -->

# Secure API Service

A small API whose security can be read from top to bottom: signing in, tokens, roles, limits
and a list of resources that belongs to each user. It is about 900 lines of Python that need
nothing but Python 3.9 or newer, and each control has a test that attacks it.

It is for developers who want to see how a control looks in code, and for reviewers and
teachers who want something small to take apart. Take a control out, run the tests, and see
which attack gets through.

## Run it

```bash
git clone https://github.com/SiteQ8/secure-api-service.git
cd secure-api-service

python3 -m src.service add-user ali --admin    # asks for a password of 12 characters or more
python3 -m src.service serve
```

In another terminal:

```bash
curl -s http://127.0.0.1:8000/api/v1/auth/login \
     -H 'Content-Type: application/json' \
     -d '{"username": "ali", "password": "..."}'

TOKEN=...    # the access_token of the answer

curl -s http://127.0.0.1:8000/api/v1/resources \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"name": "First", "description": "A test"}'

curl -s http://127.0.0.1:8000/api/v1/resources -H "Authorization: Bearer $TOKEN"
```

Or in a container, where it runs with the settings of production and asks for a key. Keep the
key: with another one, every token that was given out ends.

```bash
docker build -t secure-api-service .
export SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
docker run --rm -it -e SECRET_KEY -v api-data:/data secure-api-service add-user ali --admin
docker run -e SECRET_KEY -v api-data:/data -p 127.0.0.1:8000:8000 secure-api-service
```

## The routes

| Route | Who may call it | What it does |
| --- | --- | --- |
| `GET /health` | Anybody | Whether the service answers |
| `POST /api/v1/auth/login` | Anybody | Gives an access token for 15 minutes and a refresh token for 7 days |
| `POST /api/v1/auth/refresh` | Anybody with a refresh token | Trades it for new ones |
| `POST /api/v1/auth/logout` | Users | Ends the session, and its tokens with it |
| `GET /api/v1/users/me` | Users | The user who is signed in |
| `GET /api/v1/users` | Administrators | All users |
| `GET`, `POST /api/v1/resources` | Users | Their own resources, 50 at a time |
| `GET`, `DELETE /api/v1/resources/{id}` | Users | One of their own |
| `GET /openapi.json` | Users | This list as OpenAPI, written from the routes themselves |

## The attacks

Every line is tested in `tests/security/test_attacks.py`. The numbers are those of the OWASP
API Security Top 10 of 2023.

| What an attacker does | What stops it | Where | OWASP |
| --- | --- | --- | --- |
| Asks for a resource of somebody else | Every query names the owner. The answer is the same as for one that does not exist | `store.py` | API1 |
| Writes a token of their own | The first part of a token is fixed, then its signature is checked. "alg": "none" never gets that far | `tokens.py` | API2 |
| Guesses a password | Five tries in 15 minutes for a name from one address and 50 from anywhere, counted before the password is looked at | `app.py` | API2 |
| Finds out which names exist | The same answer for a wrong name and a wrong password, after the same work | `app.py` | API2 |
| Uses a stolen refresh token | Each works once. The second use ends the session for both | `store.py` | API2 |
| Slips in `"role": "admin"` | A field that is not in the list is refused, not passed over | `validation.py` | API3 |
| Asks without end, or sends too much | A limit for each address, 16 KB for a body, 1000 resources for a user, 15 seconds for a slow caller | `limits.py`, `app.py`, `__main__.py` | API4 |
| Calls what is for administrators | A route cannot be written without saying who may call it, and the role is read anew each time | `app.py` | API5 |
| Provokes a fault to read it | The caller gets a number and the log gets the rest | `app.py` | API8 |
| Calls from a page on another site | Sites are allowed by name, and a body has to be JSON | `app.py` | API8 |
| Looks for a forgotten route | The published list is made from the routes, so none is missing | `app.py` | API9 |
| Puts SQL into a field | Every value is a parameter | `store.py` | |
| Writes into the log | One line of JSON for each event, everything beyond ASCII escaped, and never a password or a token | `app.py` | |

API6, API7 and API10 do not come up: the service sells nothing, makes no calls of its own and
takes no data from another API.

```bash
pip install pytest
python3 -m pytest tests/security -v
```

The tests attack a copy that lives inside the test. Send nothing like it to a service that is
not yours and that you have no written permission to test.

## Settings

`.env.example` has all of them. In production the service does not start without a
`SECRET_KEY` of 32 characters, and it takes no `*` in `CORS_ORIGINS` anywhere.

## Checks

```bash
pip install -r requirements-dev.txt
./lint.sh          # what the workflows check
./lint.sh --fix    # formats first
```

## Limits

- It is made to be read. The server inside is the one that comes with Python, which speaks
  neither TLS nor HTTP/2. For real traffic run `src.service.app.Service`, a plain WSGI
  callable, under a server made for it, with TLS in front
- The limits are kept in memory, so each process counts for itself
- Behind a proxy every caller has the address of the proxy. The service believes no header
  about it, so set the limit in the proxy
- SQLite takes one writer at a time
- A second factor, a way back in after a lost password and the rotation of the signing key are
  not here

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Secure API Service is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). When OWASP publishes a new list of API risks, each new one gets a test that attacks the service, and the example in the chapter on applications is taken from it. It adds:

- The life of a token from signing in to signing out, and what happens when two people hold the same refresh token (chapter 6, Identity, Access and National Digital Identity)
- Twenty attacks on an API written as tests: take a control out and see which attack gets through (chapter 9, Application Security and Open Banking)
- What a service writes in its log about a request, and what it never writes, such as a password or a token (chapter 19, Security Operations, Threat Intelligence and Incident Response)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

واجهة برمجية صغيرة يقرأ المطور أمنها من أولها إلى آخرها، ففيها تسجيل الدخول والرموز والأدوار وحدود الطلبات، ومع كل ضابط اختبار يهاجمه.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

حين تصدر OWASP قائمة جديدة لمخاطر الواجهات البرمجية يكتب لكل خطر جديد اختبار يهاجم الخدمة، ثم يؤخذ منه مثال فصل التطبيقات.

- حياة الرمز من تسجيل الدخول إلى الخروج، وما يحدث حين يحمل شخصان رمز التجديد نفسه (الفصل 6، الهوية والمصادقة وإدارة الصلاحيات)
- 20 هجوما على واجهة برمجية كتب كل منها اختبارا، فيزيل الطالب أحد الضوابط ويرى أي هجوم ينجح (الفصل 9، أمن التطبيقات والتطوير الآمن)
- ما يكتب في السجل عن كل طلب وما لا يكتب فيه أبدا، ككلمة المرور والرمز (الفصل 14، مراقبة الأمن والعمليات الأمنية)

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE).
