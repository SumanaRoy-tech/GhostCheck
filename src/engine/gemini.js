/**
 * GhostCheck — Optional Gemini API Integration
 * Completely optional: the local deterministic NLP engine runs 100% out-of-the-box.
 * When a user supplies a Gemini API key in Settings, GhostCheck enriches the audit
 * with a concise AI second opinion and any nuanced red flags missed by regex rules.
 */
(function (global) {
  const STORAGE_KEY_API = 'ghostcheck_gemini_api_key';
  const STORAGE_KEY_MODEL = 'ghostcheck_gemini_model';
  const DEFAULT_MODEL = 'gemini-2.5-flash';

  function getSettings() {
    try {
      return {
        apiKey: localStorage.getItem(STORAGE_KEY_API) || '',
        model: localStorage.getItem(STORAGE_KEY_MODEL) || DEFAULT_MODEL
      };
    } catch {
      return { apiKey: '', model: DEFAULT_MODEL };
    }
  }

  function saveSettings({ apiKey, model }) {
    try {
      if (apiKey && apiKey.trim()) {
        localStorage.setItem(STORAGE_KEY_API, apiKey.trim());
      } else {
        localStorage.removeItem(STORAGE_KEY_API);
      }
      localStorage.setItem(STORAGE_KEY_MODEL, model || DEFAULT_MODEL);
    } catch {
      // Ignore storage restrictions in private browsing
    }
  }

  async function enrichWithGemini({ text, companyName, recruiterEmail, baseResult }) {
    const { apiKey, model } = getSettings();
    if (!apiKey) return null;

    const prompt = `You are GhostCheck, a cybersecurity & career-safety auditor specializing in internship scams, recruiter impersonation, and corporate ghost jobs.
Analyze the job posting below and return STRICT JSON (no markdown fences) matching this schema:
{
  "summary": "2-sentence sharp plain-English assessment highlighting the single biggest risk or trust factor.",
  "confidenceNote": "Short 1-sentence explanation of your reasoning.",
  "extraRedFlags": [
    {
      "phrase": "exact short quote from the posting if any subtle trap was missed",
      "title": "short risk title",
      "explanation": "plain-English why it is risky",
      "severity": "critical" or "warning"
    }
  ]
}

Context:
- Company Name: ${companyName || 'Not provided'}
- Recruiter Email/Domain: ${recruiterEmail || 'Not provided'}
- Local Engine Score: ${baseResult.overallScore}/100 (${baseResult.verdict.label})

Job Posting / Recruiter Message:
"""
${text.slice(0, 4500)}
"""`;

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(
      model
    )}:generateContent?key=${encodeURIComponent(apiKey)}`;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 9000);

    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: {
            temperature: 0.2,
            responseMimeType: 'application/json'
          }
        })
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData?.error?.message || `Gemini API returned HTTP ${resp.status}`);
      }

      const data = await resp.json();
      const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
      const cleaned = rawText.replace(/^```json\s*/i, '').replace(/```$/i, '').trim();
      const parsed = JSON.parse(cleaned);

      return {
        model,
        summary: parsed.summary || '',
        confidenceNote: parsed.confidenceNote || '',
        extraRedFlags: Array.isArray(parsed.extraRedFlags) ? parsed.extraRedFlags.slice(0, 3) : []
      };
    } finally {
      clearTimeout(timeout);
    }
  }

  global.GhostCheckGemini = {
    getSettings,
    saveSettings,
    enrichWithGemini,
    DEFAULT_MODEL
  };
})(window);
