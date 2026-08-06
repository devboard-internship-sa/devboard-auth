# Auth Microservice

An asynchronous authentication and user management microservice built with FastAPI, SQLAlchemy, PostgreSQL, and Alembic.

---

## Requirements & setup

Follow these steps to set up and run the service locally on a new machine.

### 1. Create and activate a virtual environment

```bash
# Create virtual environment
python -m venv venv

# Activate on Linux / macOS
source venv/bin/activate

# Activate on Windows (CMD)
venv\Scripts\activate.bat

# Activate on Windows (PowerShell)
venv\Scripts\Activate.ps1
```

### 2. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

---

## Environment configuration

### 1. Copy the environment file

```bash
cp .env.example .env
```

### 2. Generate a secure JWT Secret Key

Run this command in your terminal to generate a cryptographically strong random key:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

or using OpenSSL (Linux/macOS/Git Bash):
```bash
openssl rand -hex 32
```

### 3. Update `.env`

Paste your generated secret key into `.env` and configure your database connection string.

---

## Database migrations

Ensure your PostgreSQL instance is running and the database specified in `DATABASE_URL` exists.

Apply all database migrations using Alembic:

```bash
alembic upgrade head
```

(Optional) If you modify SQLAlchemy models in the future, generate new migration scripts with:

```bash
alembic revision --autogenerate -m "describe changes"
```

Or these two it the ones above are not working:

```bash
python -m alembic revision --autogenerate -m "describe change"

python -m alembic upgrade head
```

---

## Running the server

Start the application with Uvicorn:

```bash
uvicorn app.main:app --reload --port 8003
```

The API will be accessible at `http://127.0.0.1:8003`.

Interactive API docs (Swagger UI) will be available at `http://127.0.0.1:8003/docs`.

---

## Running script locally for creating a superadmin

```bash
python -m app.scripts.create_superadmin admin@super.com password
```