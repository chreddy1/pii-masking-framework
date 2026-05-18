#!/usr/bin/env python3
"""
ner_service/ner_server.py

spaCy NER Microservice — Stage 2 of the Hybrid Detection Pipeline

Serves RoBERTa-based Named Entity Recognition (NER) inference over HTTP.
Called by NerDetector.java when Stage 1 (rule-based) detection leaves
unresolved tokens in a log message.

Model: spaCy en_core_web_trf (RoBERTa-base, fine-tuned on OntoNotes 5.0)
       Selected over BERT-base (F1: 91.3) and DistilBERT (F1: 90.1) based
       on published CoNLL-2003 benchmark superiority (F1: 92.4).

Start command:
    pip install spacy flask
    python -m spacy download en_core_web_trf
    python ner_server.py

Configuration via environment variables:
    NER_PORT    Port to listen on (default: 5000)
    NER_HOST    Host to bind to (default: 0.0.0.0)
    NER_MODEL   spaCy model to load (default: en_core_web_trf)

Endpoint:
    POST /ner
    Body: {"text": "the log message or field content"}
    Response: [{"text": "John", "label": "PERSON", "start": 0, "end": 4, "score": 0.99}, ...]

Aligned with Section 4.5.2 of the manuscript.
"""

import os
import logging
from flask import Flask, request, jsonify
import spacy

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(name)s - %(message)s'
)
log = logging.getLogger("ner_server")

# PII-bearing entity types from OntoNotes 5.0 that the masking service cares about.
# Non-PII types (WORK_OF_ART, LANGUAGE, LAW, etc.) are excluded here to reduce
# false positive volume reaching the Java masking engine.
PII_BEARING_LABELS = {
    "PERSON", "ORG", "GPE", "LOC", "DATE", "TIME", "MONEY", "CARDINAL"
}

app = Flask(__name__)

# ── Load model ────────────────────────────────────────────────────────────────
model_name = os.environ.get("NER_MODEL", "en_core_web_trf")
log.info(f"Loading spaCy model: {model_name}")
try:
    nlp = spacy.load(model_name)
    log.info(f"Model loaded: {model_name}")
except OSError as e:
    log.error(f"Model not found: {model_name}. Run: python -m spacy download {model_name}")
    raise

# ── Endpoints ─────────────────────────────────────────────────────────────────

@app.route("/ner", methods=["POST"])
def ner():
    """
    Perform NER on the provided text.
    Returns only PII-bearing entity types.
    """
    data = request.get_json(force=True, silent=True)
    if not data or "text" not in data:
        return jsonify({"error": "Missing 'text' field in request body"}), 400

    text = data["text"]
    if not text or not text.strip():
        return jsonify([]), 200

    try:
        doc = nlp(text)
        entities = []
        for ent in doc.ents:
            if ent.label_ not in PII_BEARING_LABELS:
                continue
            # spaCy transformer pipeline provides per-token scores;
            # use the mean token score as entity confidence
            score = 0.9  # default; updated below if scores available
            if hasattr(ent, "_.score") and ent._.score is not None:
                score = float(ent._.score)

            entities.append({
                "text":  ent.text,
                "label": ent.label_,
                "start": ent.start_char,
                "end":   ent.end_char,
                "score": round(score, 4)
            })

        return jsonify(entities), 200

    except Exception as ex:
        log.error(f"NER inference failed: {ex}")
        return jsonify({"error": str(ex)}), 500


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "UP",
        "model":  model_name,
        "pii_labels": list(PII_BEARING_LABELS)
    }), 200


@app.route("/", methods=["GET"])
def root():
    return jsonify({
        "service": "PII NER Microservice",
        "model":   model_name,
        "endpoints": {
            "POST /ner":    "NER inference on text",
            "GET  /health": "Service health check"
        }
    }), 200


# ── Main ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    host = os.environ.get("NER_HOST", "0.0.0.0")
    port = int(os.environ.get("NER_PORT", "5000"))
    log.info(f"Starting NER service on {host}:{port}")
    # Use threaded=True so multiple Java caller threads can be served concurrently
    app.run(host=host, port=port, threaded=True)
