# please put the AI model here, thanks.

# to run on windows,
$env:LLM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:LLM_MODEL = "qwen2.5-sec"   # or "qwen2.5:3b" if you pulled it
python .\app.py
