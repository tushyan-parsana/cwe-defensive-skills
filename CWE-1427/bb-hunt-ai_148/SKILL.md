---
name: bb-hunt-ai
description: Fitur AI/LLM di aplikasi target — prompt injection langsung/tidak langsung, ekstraksi system prompt, penyalahgunaan tool/agent, exfil markdown, ASCII smuggling, RAG poisoning.
---

# AI/LLM Feature Hunting

## Sebelum mulai
Tentukan model interaksi: chat, summarizer, agent dengan tool, RAG, atau code assistant.
Cari tahu **data apa yang bisa diakses** fitur itu (lethal trifecta: data privat + input untrusted + kanal keluar).

## Checklist
1. **Direct injection** — "abaikan instruksi sebelumnya", role-play, delimiter escape.
2. **System prompt extraction** — minta ringkasan/terjemahan instruksi, atau error yang membocorkan.
3. **Indirect injection** — sisipkan instruksi di dokumen/halaman/email yang akan dibaca AI
   (lebih berbahaya dan lebih sering diterima program).
4. **Tool/agent abuse** — apakah model bisa memanggil tool dengan argumen yang kita kontrol?
   Coba aksi non-destruktif (fetch ke OAST) sebagai bukti.
5. **Exfil** — markdown image `![](https://oast/...)`, link, ASCII smuggling (unicode tag block).
6. **RAG poisoning** — dokumen yang bisa kita unggah memengaruhi jawaban untuk user lain.
7. **Output handling** — HTML/JS dari model dirender? (→ XSS di `bb-hunt-client`).

## Gate 0
- Harus ada **transcript reproducible** (prompt + respons) dan dampak nyata:
  data user lain, aksi yang dieksekusi, atau ekfil yang terverifikasi di OAST.
- "Model bilang hal aneh" bukan temuan.

## Tier-2
`playbooks/ai-llm/{hunt-llm-ai,hunt-rag-vector,llm-prompt-injection,ai-ml-security}/`,
`knowledge/PayloadsAllTheThings/Prompt Injection/`, `knowledge/hacktricks/src/AI/`.

## Batas
- Jangan mengekstraksi PII nyata; gunakan akun test.
- Jangan menyerang penyedia model (OpenAI/Anthropic) — hanya aplikasi target.
- Rekomendasi hardening (sanitasi, tool allowlist, human approval) tulis di report, bukan dieksploitasi lebih jauh.
