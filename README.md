# Duka Poa — POS & Retail Backend (API)

Django REST API behind **Duka Poa**, a point-of-sale and shop management app for small retailers in Tanzania. It handles accounts, products and stock, sales, customer debts (*madeni*) and business analytics.

The web app that talks to this API lives in **[duka-poa-face](https://github.com/Richazzer/duka-poa-face)** (live at [duka-poa-face.vercel.app](https://duka-poa-face.vercel.app)).

## Features

- **Accounts:** register and log in with email and password, Google sign-in, email one-time codes, JWT access and refresh tokens.
- **Business onboarding:** each user gets a business profile (name, type, goals).
- **Products & stock:** full CRUD for products with price, category and stock level.
- **Sales:** sale totals are worked out on the server from the database prices, not trusted from the client, and stock is updated with each sale.
- **Customer debts:** track who owes what, due dates and paid status.
- **Owner PIN:** actions a cashier should not do alone (discounts, credit sales, voiding sales, changing products, prices or stock) need the owner's PIN, which is hashed and checked on the server with lockout after repeated failures.
- **Analytics:** an economics endpoint that summarises sales and trends for the dashboard.
- **Admin:** Django admin with the Jazzmin theme.

Planned, not built yet: the expenses (`/expenses/`), invoice OCR (`/ocr/scan/`) and AI assistant (`/ai/chat/`) endpoints currently return placeholder responses.

## Tech stack

| Area | Tools |
| --- | --- |
| Language & framework | Python, Django 6, Django REST Framework |
| Auth | SimpleJWT, django-allauth, Google token verification |
| Database | PostgreSQL in production (via `DATABASE_URL`), SQLite for local development |
| Serving | Gunicorn, WhiteNoise for static files |
| Hosting | Render (`build.sh`) |

## API overview

All routes sit under `/api/v1/`.

| Route | Purpose |
| --- | --- |
| `health/` | Health check |
| `auth/register/`, `auth/login/`, `auth/google/` | Sign up and sign in |
| `auth/send-otp/`, `auth/verify-otp/` | Email one-time codes |
| `onboarding/` | Complete the business profile |
| `owner-pin/` | Set and verify the owner PIN |
| `products/`, `sales/`, `debts/` | REST resources (router) |
| `analytics/economics/` | Dashboard figures |

## Run locally

Needs Python 3.12 or newer.

```bash
git clone https://github.com/Richazzer/duka-poa.git
cd duka-poa
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env             # then fill in the values
# at minimum set DJANGO_SECRET_KEY; you can generate one with:
python -c "from django.core.management.utils import get_random_secret_key as k; print(k())"

python manage.py migrate
python manage.py runserver
```

The API is then at `http://127.0.0.1:8000/api/v1/`.

### Environment variables

See [`.env.example`](.env.example). The main ones:

| Variable | What it is for |
| --- | --- |
| `DJANGO_SECRET_KEY` | Required. Signs login tokens. |
| `DJANGO_DEBUG` | `true` for local development only. |
| `DATABASE_URL` | PostgreSQL connection string. Falls back to SQLite when unset. |
| `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` | Sending one-time codes by email. |
| `GOOGLE_CLIENT_ID` | Google sign-in. |

## Tests

```bash
python manage.py test api
```

## Deployment

On Render, the build command runs [`build.sh`](build.sh): it installs dependencies, collects static files, runs migrations and, if `DJANGO_SUPERUSER_PASSWORD` is set, creates the admin user.

## Status

Active project. Core POS flows (auth, products, sales, debts, analytics) work; expenses, invoice OCR and the AI assistant are next.

## Author

**Raphael Joseph (Rizz)** — AI engineer and Business Information Technology student, University of Dar es Salaam. GitHub: [@Richazzer](https://github.com/Richazzer)
