# TDS GA7 Release Gate

Deterministic FastAPI implementation for `POST /release-gate`.

## Local test

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q
uvicorn app:app --reload
```

Open:

- Health: `GET http://127.0.0.1:8000/`
- Policy: `POST http://127.0.0.1:8000/release-gate`

## GitHub evidence

The workflow is located at:

`.github/workflows/release-gate.yml`

Required workflow name:

`TDS GA7 Release Gate`

Required identity step:

`TDS identity: 22f3002460@ds.study.iitm.ac.in`

The repository must be public and a successful workflow run must occur after the assignment opened.

## Cloud Run deployment

```bash
gcloud run deploy tds-ga7-release-gate \
  --source . \
  --region asia-south1 \
  --allow-unauthenticated
```

After deployment, test:

```bash
curl https://YOUR-CLOUD-RUN-URL/
```

Your graded endpoint is:

`https://YOUR-CLOUD-RUN-URL/release-gate`
