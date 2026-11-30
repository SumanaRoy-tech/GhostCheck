/**
 * GhostCheck — Deterministic Multi-Factor Risk Analysis Engine
 * Runs 100% locally in-browser with zero external backend dependencies.
 * Evaluates:
 *   1. Financial & Fee Safety (40% weight + hard scam cap)
 *   2. Role & Requirement Realism (30% weight)
 *   3. Recruiter & Domain Authenticity (30% weight)
 */
(function (global) {
  const FREE_EMAIL_DOMAINS = [
    'gmail.com',
    'yahoo.com',
    'yahoo.co.in',
    'hotmail.com',
    'outlook.com',
    'live.com',
    'rediffmail.com',
    'protonmail.com',
    'proton.me',
    'icloud.com',
    'aol.com',
    'mail.com',
    'yandex.com',
    'gmx.com'
  ];

  const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.buzz', '.work', '.loan'];

  /**
   * Pattern catalog for red flags & positive trust signals.
   * Each rule defines:
   *  - id, category ('financial' | 'realism' | 'authenticity')
   *  - severity ('critical' | 'warning')
   *  - penalty: points deducted from that category's sub-score
   *  - hardCap: optional cap applied to the overall legitimacy score
   *  - title: short crisp label
   *  - explanation: plain-English explanation of WHY this phrase is a trap
   *  - regex: global case-insensitive regex to extract exact spans
   */
  const RISK_RULES = [
    // ========================
    // 1. FINANCIAL & FEE SAFETY
    // ========================
    {
      id: 'upfront-fee',
      category: 'financial',
      severity: 'critical',
      penalty: 58,
      hardCap: 34,
      title: 'Upfront Registration / Deposit Fee',
      explanation:
        'Legitimate employers NEVER charge candidates for registration, onboarding, offer letters, ID cards, training kits, or refundable laptop deposits. Asking for upfront money is the #1 signature of an advance-fee internship scam.',
      regex:
        /\b(?:(?:100%\s*)?refundable\s+)?(?:registration|application|onboarding|training|certification|processing|documentation|id\s*card|kit|laptop|equipment|security)\s*(?:&|and|\/)?\s*(?:laptop|equipment|security|registration|training|kit)?\s*(?:fee|fees|deposit|charge|charges|payment)(?:\s+of\s+(?:₹|rs\.?|inr|\$|usd)?\s*[\d,]+)?|\bpay\s+(?:a\s+)?(?:(?:small|nominal|one-time|refundable)\s+)?(?:₹|rs\.?|inr|\$|usd)\s*[\d,]+|\b(?:₹|rs\.?|inr|\$|usd)\s*[\d,]+\s*(?:registration|deposit|fee|charge|onboarding)/gi
    },
    {
      id: 'informal-payment-rails',
      category: 'financial',
      severity: 'critical',
      penalty: 40,
      hardCap: 38,
      title: 'Informal / Irreversible Payment Method',
      explanation:
        'Requesting payments via personal UPI, GPay, PhonePe, Paytm, crypto/USDT, gift cards, or wire transfer bypasses corporate billing and makes recovering stolen funds nearly impossible.',
      regex:
        /\b(?:upi|gpay|google\s*pay|phonepe|paytm|crypto(?:currency)?|usdt|bitcoin|btc|ethereum|gift\s*card|wire\s*transfer|western\s*union|cash\s*app|zelle|venmo)(?:\s*\/\s*(?:gpay|phonepe|paytm|upi))*/gi
    },
    {
      id: 'sensitive-pii-request',
      category: 'financial',
      severity: 'critical',
      penalty: 28,
      hardCap: 42,
      title: 'Premature KYC / Bank Details Request',
      explanation:
        'Asking for Aadhaar, PAN, SSN, passport, or bank details over chat/email before a verified offer and HR portal onboarding exposes you to identity theft and mule-account fraud.',
      regex:
        /\b(?:aadhaar|aadhar|pan\s*card|bank\s*(?:account\s*)?details|ssn|social\s*security\s*number|debit\s*card|credit\s*card|cvv|otp|payment\s*screenshot)\b/gi
    },
    {
      id: 'unrealistic-stipend',
      category: 'financial',
      severity: 'critical',
      penalty: 26,
      hardCap: 44,
      title: 'Unrealistic Pay-for-Minimal-Work Claim',
      explanation:
        'Promising unusually high guaranteed payouts (e.g., ₹45,000/month or thousands daily) for 1–2 hours/day from a mobile phone is classic bait used to lower skepticism before demanding a fee.',
      regex:
        /\b(?:guaranteed\s+stipend(?:\s*:\s*(?:₹|rs\.?|\$)\s*[\d,]+(?:\/month|\/mo)?)?|earn\s+(?:₹|rs\.?|\$)\s*[\d,]+\s*(?:daily|per\s*day|weekly|per\s*week)|(?:₹|rs\.?|\$)\s*[\d,]+\/month\s+for\s+(?:just\s+)?[1-3]\s*(?:hrs?|hours?)\/day|work\s+(?:just\s+)?[1-3]\s*(?:hrs?|hours?)(?:\/day|\s*a\s*day)\s+(?:flexible\s+)?(?:work\s+)?from\s+mobile|easy\s+money|no\s+skills?\s+required|100%\s*ppo\s*guaranteed|free\s+(?:macbook|iphone|laptop)\s*(?:\/|\s+laptop)?\s*(?:welcome\s*)?kit)/gi
    },
    {
      id: 'no-interview-selection',
      category: 'realism',
      severity: 'warning',
      penalty: 24,
      title: 'No Interview / Direct Selection Hook',
      explanation:
        'Reputable companies evaluate candidates before extending an offer. "No technical interview required" or "direct selection" is unrealistic and frequently used in mass-blasted scam offers to hook eager applicants.',
      regex:
        /\b(?:no\s+(?:technical\s+)?interview\s+required|direct\s+selection|selected\s+without\s+(?:an?\s+)?interview|instant\s+offer\s+letter|guaranteed\s+(?:placement|selection|job)|100%\s*ppo\s*guaranteed|work\s+from\s+mobile|just\s+[1-3]\s*(?:hrs?|hours?)\/day)\b/gi
    },

    // =============================
    // 2. ROLE & REQUIREMENT REALISM
    // =============================
    {
      id: 'evergreen-reposted',
      category: 'realism',
      severity: 'warning',
      penalty: 28,
      title: 'Evergreen / Perpetually Reposted Listing',
      explanation:
        'Companies often leave "evergreen pipeline" or repeatedly reposted listings open with no active headcount to collect resumes, signal growth to investors, or comply with internal policies — resulting in ghosted applications.',
      regex:
        /\b(?:evergreen\s*(?:pipeline|role|requisition)?|reposted\s+\d+\s+(?:weeks?|months?)\s+ago|always\s+accepting\s+applications|build\s+our\s+(?:global\s+)?talent\s+pipeline|future\s+(?:openings|pooled\s+requisitions)|if\s+headcount\s+opens|over\s+100\s+applicants|100\+\s+applicants)\b/gi
    },
    {
      id: 'vague-duties',
      category: 'realism',
      severity: 'warning',
      penalty: 18,
      title: 'Vague / Generic Job Responsibilities',
      explanation:
        'Real hiring managers describe specific deliverables, tools, and team context. Boilerplate phrases like "various cross-functional initiatives" and "other duties as assigned" often indicate a recycled or speculative ghost posting.',
      regex:
        /\b(?:various\s+cross-functional\s+initiatives(?:\s+and\s+strategic\s+deliverables)?(?:\s+as\s+assigned)?|other\s+duties\s+as\s+assigned|cannot\s+provide\s+individual\s+status\s+updates)\b/gi
    },
    {
      id: 'buzzword-stuffing',
      category: 'realism',
      severity: 'warning',
      penalty: 16,
      title: 'Corporate Buzzword Stuffing',
      explanation:
        'Heavy reliance on clichés ("rockstar", "10x", "wear many hats", "synergize paradigms") instead of concrete technical scope is a hallmark of poorly scoped roles, burnout traps, or copy-pasted ghost listings.',
      regex:
        /\b(?:rockstar(?:\s+10x)?|10x\s+(?:developer|engineer|self-starter)|coding\s+ninja|tech\s+guru|wear\s+many\s+hats|synergize\s+next-gen\s+paradigms|thrives\s+in\s+ambiguity|fast-paced\s+dynamic\s+environment)\b/gi
    },
    {
      id: 'opaque-compensation',
      category: 'realism',
      severity: 'warning',
      penalty: 12,
      title: 'Hidden / Opaque Compensation',
      explanation:
        'Omitting a salary or stipend range ("competitive compensation commensurate with experience") correlates strongly with low-intent ghost jobs and under-market offers.',
      regex:
        /\b(?:competitive\s+(?:compensation|salary|package)\s+commensurate\s+with\s+experience|salary\s+not\s+disclosed|best\s+in\s+industry\s+package)\b/gi
    },

    // ====================================
    // 3. RECRUITER & DOMAIN AUTHENTICITY
    // ====================================
    {
      id: 'off-platform-messaging',
      category: 'authenticity',
      severity: 'critical',
      penalty: 32,
      hardCap: 48,
      title: 'Off-Platform Telegram / WhatsApp Recruiting',
      explanation:
        'Steering candidates away from official ATS portals or LinkedIn onto encrypted chat apps like Telegram or personal WhatsApp numbers lets scammers evade moderation, impersonate real brands, and disappear after collecting fees.',
      regex:
        /\b(?:do\s+not\s+reply\s+on\s+linkedin|(?:send|message|contact|dm|ping|reach\s+out)[^.\n]{0,45}\b(?:telegram|whatsapp|signal)\b|(?:on\s+)?telegram\s*\([^)]+\)|whatsapp\s*\([^)]+\)|t\.me\/[a-z0-9_]+|wa\.me\/[0-9+]+)\b/gi
    },
    {
      id: 'high-pressure-urgency',
      category: 'authenticity',
      severity: 'critical',
      penalty: 26,
      title: 'High-Pressure Urgency & Artificial Scarcity',
      explanation:
        'Manufactured deadlines ("only 4 slots left", "pay today before 8 PM", "offer expires tonight", "first come first served") are classic social-engineering tactics meant to rush you before you can research the company.',
      regex:
        /\b(?:urgent\s+hiring|urgently\s+hiring|only\s+\d+\s+slots?\s+left|limited\s+slots?|pay\s+(?:today|now|immediately)|today\s+before\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)|offer\s+expires\s+tonight|act\s+fast|first\s+come\s+first\s+served|respond\s+immediately|confirm\s+immediately|within\s+\d+\s+hours?)\b/gi
    },
    {
      id: 'unsolicited-congrats',
      category: 'authenticity',
      severity: 'warning',
      penalty: 16,
      title: 'Unsolicited Mass-Blast Greeting',
      explanation:
        'Generic "Dear Candidate, CONGRATULATIONS!! Your resume has been directly shortlisted" intros with excessive punctuation are commonly mass-sent via scraped phone/email lists.',
      regex:
        /\b(?:congratulations!{2,}|your\s+resume\s+has\s+been\s+directly\s+shortlisted|dear\s+candidate,)\b/gi
    },
    {
      id: 'shortened-links',
      category: 'authenticity',
      severity: 'warning',
      penalty: 18,
      title: 'Obfuscated / Shortened URL',
      explanation:
        'Shortened links (bit.ly, tinyurl, rb.gy) hide the true destination domain and are frequently used in credential-harvesting and fake payment portal scams.',
      regex: /\bhttps?:\/\/(?:bit\.ly|tinyurl\.com|rb\.gy|t\.co|cutt\.ly|is\.gd)\/\S+/gi
    }
  ];

  const POSITIVE_RULES = [
    {
      id: 'explicit-no-fee',
      category: 'financial',
      bonus: 10,
      label: 'Explicit Zero-Fee Policy',
      detail: 'Posting explicitly states candidates are never charged at any stage.',
      regex: /\b(?:never\s+charges?\s+any\s+fee|no\s+(?:application|registration|upfront)\s+fee|free\s+to\s+apply)\b/gi
    },
    {
      id: 'transparent-comp',
      category: 'realism',
      bonus: 12,
      label: 'Transparent Compensation Band',
      detail: 'Lists a realistic salary/stipend range with structured benefits.',
      regex:
        /(?:₹\s*\d{1,2}\s*[–-]\s*\d{1,2}\s*lpa|\$\s*\d{2,3},?\d{0,3}\s*[–-]\s*\$?\d{2,3},?\d{0,3}(?:\s*\/(?:yr|year|hr))?|₹\s*\d{1,2},000\s*[–-]\s*₹?\d{1,2},000\s*\/(?:mo|month)|esops?\s*\+\s*comprehensive\s+health\s+insurance)/gi
    },
    {
      id: 'structured-interview',
      category: 'realism',
      bonus: 12,
      label: 'Structured Multi-Stage Interview Process',
      detail: 'Defines clear interview rounds, timeline, and avoids unpaid take-home exploitation.',
      regex:
        /\b(?:\d-stage\s+interview\s+process|completed\s+within\s+\d+\s+business\s+days|no\s+unpaid\s+take-home|pairing\s+session|hiring\s+manager)\b/gi
    },
    {
      id: 'official-careers-url',
      category: 'authenticity',
      bonus: 12,
      label: 'Official Careers Portal Link',
      detail: 'Directs applications to a structured company careers portal URL.',
      regex: /https?:\/\/[a-z0-9.-]+\.[a-z]{2,}\/careers(?:\/[a-z0-9-_]+)?/gi
    }
  ];

  /**
   * Checks for explicit contradiction between entry-level / intern title
   * and multi-year senior experience requirements (e.g. "Entry-Level Intern" + "5+ years").
   */
  function detectExperienceContradictions(text) {
    const entryLevelRegex = /\b(?:entry[-\s]?level|intern(?:ship)?|fresher|junior|graduate\s+trainee|new\s+grad)\b/i;
    const isEntryRole = entryLevelRegex.test(text);
    if (!isEntryRole) return [];

    const findings = [];
    const expRegex = /\b([3-9]|1[0-9])\+?\s*(?:years?|yrs?)\s+(?:of\s+)?(?:hands-on\s+|production\s+|proven\s+)?(?:experience|building|leading|working)[^.\n]{0,65}/gi;
    let match;
    while ((match = expRegex.exec(text)) !== null) {
      const years = parseInt(match[1], 10);
      if (years >= 3) {
        findings.push({
          ruleId: 'experience-contradiction',
          category: 'realism',
          severity: years >= 5 ? 'critical' : 'warning',
          penalty: years >= 5 ? 32 : 20,
          title: 'Contradictory Experience vs. Role Level',
          explanation: `This listing is labeled as an entry-level / intern position, yet demands ${years}+ years of production experience. Impossible requirements are a major indicator of a ghost job, an internally pre-filled role, or a poorly copied listing.`,
          phrase: match[0].trim(),
          start: match.index,
          end: match.index + match[0].length
        });
      }
    }
    return findings;
  }

  /**
   * Extract emails from both optional input field and pasted body,
   * then evaluate corporate vs. free webmail vs. lookalike domains.
   */
  function analyzeDomains(text, recruiterEmailInput, companyNameInput) {
    const emailRegex = /[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;
    const foundEmails = [];
    const seen = new Set();

    const addEmail = (full, domain, source, start, end) => {
      const lowerFull = full.toLowerCase();
      const lowerDomain = domain.toLowerCase();
      if (!seen.has(lowerFull + ':' + source + ':' + start)) {
        seen.add(lowerFull + ':' + source + ':' + start);
        foundEmails.push({ full: lowerFull, domain: lowerDomain, source, start, end });
      }
    };

    let match;
    while ((match = emailRegex.exec(text)) !== null) {
      addEmail(match[0], match[1], 'body', match.index, match.index + match[0].length);
    }

    if (recruiterEmailInput && recruiterEmailInput.trim()) {
      const trimmed = recruiterEmailInput.trim();
      const m = trimmed.match(/([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))/);
      if (m) {
        addEmail(m[1], m[2], 'input', -1, -1);
      } else if (/^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(trimmed)) {
        addEmail(trimmed, trimmed, 'input', -1, -1);
      }
    }

    const flags = [];
    const positives = [];
    let authPenalty = 0;
    let hardCap = null;

    // Normalize company name tokens to check domain alignment
    const companyTokens = (companyNameInput || '')
      .toLowerCase()
      .replace(/\b(pvt|ltd|inc|llc|corp|technologies|tech|solutions|systems|labs|india|global|enterprise)\b/g, '')
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 3);

    const evaluatedDomains = new Set();

    foundEmails.forEach((em) => {
      const isFree = FREE_EMAIL_DOMAINS.includes(em.domain);
      const hasSuspiciousTld = SUSPICIOUS_TLDS.some((tld) => em.domain.endsWith(tld));
      const isLookalikeCareers = /(?:careers|hiring|jobs|hr|recruit)[^.]*\./i.test(em.domain) && /-/.test(em.domain);

      if (isFree) {
        if (!evaluatedDomains.has('free:' + em.domain)) {
          authPenalty += 38;
          hardCap = hardCap === null ? 52 : Math.min(hardCap, 52);
          evaluatedDomains.add('free:' + em.domain);
        }
        flags.push({
          ruleId: 'free-webmail-domain',
          category: 'authenticity',
          severity: 'critical',
          penalty: 38,
          title: 'Free Consumer Email Domain Used for Hiring',
          explanation: `Recruiter contact "${em.full}" uses a free webmail provider (@${em.domain}) instead of a verified corporate domain. Legitimate companies send interview invites and offers from official company domains.`,
          phrase: em.full,
          start: em.start,
          end: em.end,
          source: em.source
        });
      } else if (hasSuspiciousTld) {
        if (!evaluatedDomains.has('tld:' + em.domain)) {
          authPenalty += 30;
          evaluatedDomains.add('tld:' + em.domain);
        }
        flags.push({
          ruleId: 'suspicious-tld',
          category: 'authenticity',
          severity: 'critical',
          penalty: 30,
          title: 'High-Risk / Disposable Domain Extension',
          explanation: `The domain "${em.domain}" uses a low-cost TLD commonly abused by throwaway phishing and fake-internship sites.`,
          phrase: em.full,
          start: em.start,
          end: em.end,
          source: em.source
        });
      } else if (isLookalikeCareers) {
        if (!evaluatedDomains.has('lookalike:' + em.domain)) {
          authPenalty += 16;
          evaluatedDomains.add('lookalike:' + em.domain);
        }
        flags.push({
          ruleId: 'hyphenated-careers-domain',
          category: 'authenticity',
          severity: 'warning',
          penalty: 16,
          title: 'Separate Hyphenated Careers Domain',
          explanation: `The contact domain "${em.domain}" uses a hyphenated careers-only domain rather than the primary corporate domain. Always verify on the company's main website before applying.`,
          phrase: em.full,
          start: em.start,
          end: em.end,
          source: em.source
        });
      } else {
        if (!evaluatedDomains.has('corp:' + em.domain)) {
          evaluatedDomains.add('corp:' + em.domain);
          const matchesCompany =
            companyTokens.length === 0 || companyTokens.some((tok) => em.domain.includes(tok));
          if (matchesCompany) {
            positives.push({
              id: 'verified-corp-domain',
              category: 'authenticity',
              bonus: 14,
              label: 'Official Corporate Email Domain',
              detail: `Contact uses a dedicated corporate domain (@${em.domain})${
                companyNameInput ? ` consistent with ${companyNameInput}` : ''
              }.`,
              phrase: em.full,
              start: em.start,
              end: em.end
            });
          } else {
            authPenalty += 12;
            flags.push({
              ruleId: 'domain-company-mismatch',
              category: 'authenticity',
              severity: 'warning',
              penalty: 12,
              title: 'Recruiter Domain Does Not Match Company Name',
              explanation: `The email domain "@${em.domain}" doesn't obviously match "${companyNameInput}". Confirm whether this is an authorized third-party staffing agency.`,
              phrase: em.full,
              start: em.start,
              end: em.end,
              source: em.source
            });
          }
        }
      }
    });

    return { foundEmails, flags, positives, authPenalty, hardCap };
  }

  /**
   * Deduplicate overlapping highlight spans so we can render clean non-overlapping
   * inline chips over the original pasted text.
   */
  function resolveInlineSpans(rawSpans) {
    const valid = rawSpans
      .filter((s) => typeof s.start === 'number' && s.start >= 0 && s.end > s.start)
      .sort((a, b) => {
        if (a.start !== b.start) return a.start - b.start;
        // Prefer critical over warning over positive, then longer span
        const rank = { critical: 3, warning: 2, positive: 1 };
        const diff = (rank[b.severity] || 0) - (rank[a.severity] || 0);
        if (diff !== 0) return diff;
        return b.end - a.end;
      });

    const resolved = [];
    let cursor = -1;
    for (const span of valid) {
      if (span.start >= cursor) {
        resolved.push(span);
        cursor = span.end;
      }
    }
    return resolved;
  }

  /**
   * Build tailored verification checklist based on detected risks & context.
   */
  function buildChecklist(verdictKey, flags, context) {
    const { text, companyName, hasIndiaContext, hasFreeEmail, hasFeeAsk, hasGhostSignals } = context;
    const companyLabel = companyName ? `"${companyName}"` : 'the company';
    const items = [];

    if (verdictKey === 'scam') {
      items.push({
        id: 'never-pay',
        priority: 'high',
        text: 'Do NOT pay any registration, laptop deposit, training, or verification fee — legitimate employers never charge candidates.'
      });
      if (hasIndiaContext) {
        items.push({
          id: 'mca-cin',
          priority: 'high',
          text: `Verify ${companyLabel} CIN & active legal status on the official MCA Portal (mca.gov.in) before sharing any ID documents.`
        });
        items.push({
          id: 'report-chakshu',
          priority: 'medium',
          text: 'Report suspicious UPI IDs, WhatsApp numbers, or Telegram handles on Sanchar Saathi Chakshu (sancharsaathi.gov.in) or cybercrime.gov.in.'
        });
      } else {
        items.push({
          id: 'verify-registry',
          priority: 'high',
          text: `Verify ${companyLabel} legal registration, domain age (WHOIS), and official LinkedIn presence independently.`
        });
      }
      items.push({
        id: 'do-not-share-kyc',
        priority: 'high',
        text: 'Avoid sending Aadhaar, PAN, SSN, passport scans, or bank details over WhatsApp, Telegram, or personal Gmail.'
      });
      items.push({
        id: 'check-careers-direct',
        priority: 'medium',
        text: `Search ${companyLabel}'s official website directly (not via links in the message) to confirm whether this role actually exists.`
      });
    } else if (verdictKey === 'ghost') {
      items.push({
        id: 'official-careers-req',
        priority: 'high',
        text: `Verify if this exact job requisition is still listed on ${companyLabel}'s official careers page (not just a scraped LinkedIn repost).`
      });
      items.push({
        id: 'check-repost-age',
        priority: 'high',
        text: 'Check original posting date and repost frequency — roles reposted repeatedly for 30+ days often indicate frozen headcount.'
      });
      items.push({
        id: 'reach-team-member',
        priority: 'medium',
        text: `Message a current engineer or recruiter at ${companyLabel} on LinkedIn to confirm the team is actively interviewing before spending hours tailoring a resume.`
      });
      if (hasFreeEmail) {
        items.push({
          id: 'confirm-email-domain',
          priority: 'high',
          text: 'Request communication from an official corporate email domain before sharing personal information.'
        });
      }
      items.push({
        id: 'cap-time-roi',
        priority: 'medium',
        text: 'Cap your application effort at 10–15 minutes and avoid unpaid multi-day take-home assignments unless a real hiring manager is engaged.'
      });
    } else {
      items.push({
        id: 'apply-official-portal',
        priority: 'medium',
        text: `Apply directly via ${companyLabel}'s official careers portal and double-check the URL matches the main company domain.`
      });
      items.push({
        id: 'verify-recruiter-linkedin',
        priority: 'medium',
        text: 'Cross-check the recruiter and Hiring Manager profiles on LinkedIn to confirm tenure and active hiring.'
      });
      items.push({
        id: 'benchmark-comp',
        priority: 'low',
        text: 'Benchmark the listed compensation band on Levels.fyi, Glassdoor, or AmbitionBox ahead of your intro call.'
      });
      items.push({
        id: 'stay-vigilant-fees',
        priority: 'low',
        text: 'Even with a strong legitimacy score, never share bank OTPs or pay upfront onboarding fees at later stages.'
      });
    }

    if (hasFeeAsk && verdictKey !== 'scam') {
      items.unshift({
        id: 'fee-safety-alert',
        priority: 'high',
        text: 'A potential fee or deposit mention was detected — confirm explicitly that zero payment is required.'
      });
    }

    if (hasGhostSignals && verdictKey === 'legit') {
      items.push({
        id: 'confirm-active-req',
        priority: 'low',
        text: 'Ask the recruiter about expected interview timeline and target start date during the intro call.'
      });
    }

    return items.slice(0, 5);
  }

  /**
   * Main deterministic analyzer entry point.
   */
  function analyzeJobPosting({ text = '', companyName = '', recruiterEmail = '' }) {
    const cleanText = String(text || '');
    const trimmed = cleanText.trim();

    if (!trimmed) {
      return null;
    }

    const rawFindings = [];
    const ruleHitCounts = {};
    const categoryPenalties = { financial: 0, realism: 0, authenticity: 0 };
    let overallHardCap = null;

    // 1. Run regex pattern catalog
    RISK_RULES.forEach((rule) => {
      rule.regex.lastIndex = 0;
      let match;
      let hitsForRule = 0;
      while ((match = rule.regex.exec(cleanText)) !== null) {
        hitsForRule += 1;
        rawFindings.push({
          id: `${rule.id}-${match.index}`,
          ruleId: rule.id,
          category: rule.category,
          severity: rule.severity,
          penalty: rule.penalty,
          title: rule.title,
          explanation: rule.explanation,
          phrase: match[0].trim(),
          start: match.index,
          end: match.index + match[0].length,
          source: 'body'
        });
        if (hitsForRule >= 4) break; // avoid over-penalizing repeated words
      }

      if (hitsForRule > 0) {
        ruleHitCounts[rule.id] = hitsForRule;
        // First hit takes full penalty, additional hits add diminishing 25% penalty
        const totalPenalty = rule.penalty + Math.min(hitsForRule - 1, 2) * Math.round(rule.penalty * 0.25);
        categoryPenalties[rule.category] += totalPenalty;
        if (typeof rule.hardCap === 'number') {
          overallHardCap = overallHardCap === null ? rule.hardCap : Math.min(overallHardCap, rule.hardCap);
        }
      }
    });

    // 2. Check experience vs. level contradictions
    const contradictions = detectExperienceContradictions(cleanText);
    contradictions.forEach((c, idx) => {
      rawFindings.push({ ...c, id: `contradiction-${idx}`, source: 'body' });
      categoryPenalties.realism += idx === 0 ? c.penalty : Math.round(c.penalty * 0.45);
    });

    // 3. Analyze domains & recruiter email
    const domainAudit = analyzeDomains(cleanText, recruiterEmail, companyName);
    domainAudit.flags.forEach((f, idx) => {
      rawFindings.push({ ...f, id: `domain-${idx}` });
    });
    categoryPenalties.authenticity += domainAudit.authPenalty;
    if (domainAudit.hardCap !== null) {
      overallHardCap =
        overallHardCap === null ? domainAudit.hardCap : Math.min(overallHardCap, domainAudit.hardCap);
    }

    // 4. Stylistic / structural heuristics
    const exclamations = (cleanText.match(/!{2,}/g) || []).length;
    if (exclamations >= 1) {
      categoryPenalties.authenticity += Math.min(exclamations * 6, 12);
    }

    const words = trimmed.split(/\s+/).filter(Boolean);
    const wordCount = words.length;
    const isVeryShort = wordCount < 30;
    if (isVeryShort && rawFindings.length === 0) {
      categoryPenalties.realism += 18;
    }

    // Check if compensation is completely absent on a long posting
    const hasCompensationMention =
      /(?:₹|rs\.?|inr|\$|€|£|lpa|ctc|stipend|salary|compensation|\/hr|\/hour|\/month|\/year|per\s+annum)/i.test(
        cleanText
      );
    if (!hasCompensationMention && wordCount >= 45) {
      categoryPenalties.realism += 8;
    }

    // Check for structured role detail (positive baseline for real engineering/professional roles)
    const positives = [...domainAudit.positives];
    const positiveSpans = [];
    const categoryBonuses = { financial: 0, realism: 0, authenticity: 0 };

    domainAudit.positives.forEach((p, idx) => {
      categoryBonuses.authenticity += p.bonus;
      if (p.start >= 0) {
        positiveSpans.push({
          id: `pos-dom-${idx}`,
          severity: 'positive',
          title: p.label,
          explanation: p.detail,
          phrase: p.phrase,
          start: p.start,
          end: p.end
        });
      }
    });

    POSITIVE_RULES.forEach((pr) => {
      pr.regex.lastIndex = 0;
      const m = pr.regex.exec(cleanText);
      if (m) {
        positives.push({
          id: pr.id,
          category: pr.category,
          label: pr.label,
          detail: pr.detail,
          phrase: m[0].trim()
        });
        categoryBonuses[pr.category] += pr.bonus;
        positiveSpans.push({
          id: `pos-${pr.id}`,
          severity: 'positive',
          title: pr.label,
          explanation: pr.detail,
          phrase: m[0].trim(),
          start: m.index,
          end: m.index + m[0].length
        });
      }
    });

    // Concrete bullet structure & role clarity bonus
    const bulletLines = (cleanText.match(/^\s*[-•*]\s+.+/gm) || []).length;
    if (bulletLines >= 4 && contradictions.length === 0 && !ruleHitCounts['vague-duties']) {
      categoryBonuses.realism += 8;
      positives.push({
        id: 'clear-scope',
        category: 'realism',
        label: 'Well-Structured Role Scope',
        detail: 'Clearly outlines concrete responsibilities and qualifications with structured bullet points.'
      });
    }

    // 5. Compute the 3 Sub-Scores (0-100)
    const clamp = (n, min, max) => Math.max(min, Math.min(max, Math.round(n)));

    // Baseline calibrated so transparent verified roles score ~93-97 rather than an artificial flat 100
    const financialScore = clamp(
      94 - categoryPenalties.financial + Math.min(categoryBonuses.financial, 4),
      4,
      98
    );
    const realismScore = clamp(
      82 - categoryPenalties.realism + Math.min(categoryBonuses.realism, 14),
      8,
      97
    );
    const authenticityScore = clamp(
      80 - categoryPenalties.authenticity + Math.min(categoryBonuses.authenticity, 16),
      6,
      97
    );

    // Weighted overall score
    let overallScore = Math.round(
      financialScore * 0.4 + realismScore * 0.3 + authenticityScore * 0.3
    );

    // Apply hard safety cap if severe scam triggers fired
    if (overallHardCap !== null) {
      overallScore = Math.min(overallScore, overallHardCap);
    }

    // Extra compound scam penalty: financial + authenticity both critical
    if (financialScore <= 40 && authenticityScore <= 45) {
      overallScore = Math.min(overallScore, 24);
    }

    overallScore = clamp(overallScore, 2, 99);

    // 6. Verdict determination (exact requested thresholds & direct 1-line reasons)
    let verdict;
    if (overallScore >= 80) {
      verdict = {
        key: 'legit',
        label: 'Likely Legitimate',
        tone: 'emerald',
        summary:
          'Transparent role scope and verified corporate domain signals with no financial red flags.'
      };
    } else if (overallScore >= 45) {
      verdict = {
        key: 'ghost',
        label: 'Suspected Ghost Job',
        tone: 'amber',
        summary:
          'No upfront fee detected, but contradictory requirements and evergreen pipeline wording point to low hiring intent.'
      };
    } else {
      verdict = {
        key: 'scam',
        label: 'High Scam Risk',
        tone: 'crimson',
        summary:
          'Upfront fee demands, informal payment rails, or off-platform recruiting detected — do not apply or pay.'
      };
    }

    // 7. Build deduplicated explanation list (unique by ruleId + lowercase phrase)
    const uniqueFlags = [];
    const seenFlagKeys = new Set();
    const sortedFlags = [...rawFindings].sort((a, b) => {
      const rank = { critical: 2, warning: 1 };
      return (rank[b.severity] || 0) - (rank[a.severity] || 0);
    });

    sortedFlags.forEach((f) => {
      const dedupeKey = `${f.ruleId}::${f.phrase.toLowerCase()}`;
      if (!seenFlagKeys.has(dedupeKey)) {
        seenFlagKeys.add(dedupeKey);
        uniqueFlags.push(f);
      }
    });

    // Inline text highlight spans (non-overlapping)
    const inlineFlagSpans = resolveInlineSpans(rawFindings);
    const inlinePositiveSpans = resolveInlineSpans(positiveSpans);

    // Sub-score summaries
    const subScores = [
      {
        id: 'financial',
        label: 'Financial & Fee Safety',
        score: financialScore,
        weight: '40%',
        status: financialScore >= 80 ? 'Safe' : financialScore >= 50 ? 'Caution' : 'Critical',
        description:
          financialScore >= 80
            ? 'No upfront fees, deposits, or suspicious payment channels detected.'
            : financialScore >= 50
            ? 'Unusual pay promises or missing compensation clarity detected.'
            : 'High-risk payment ask, deposit demand, or unrealistic payout bait found.'
      },
      {
        id: 'realism',
        label: 'Role & Requirement Realism',
        score: realismScore,
        weight: '30%',
        status: realismScore >= 80 ? 'Realistic' : realismScore >= 50 ? 'Questionable' : 'Ghost / Inflated',
        description:
          realismScore >= 80
            ? 'Clear responsibilities, realistic seniority alignment, and concrete role scope.'
            : realismScore >= 50
            ? 'Contains vague duties, missing details, or minor buzzword inflation.'
            : 'Contradictory experience requirements, evergreen reposting, or heavy boilerplate.'
      },
      {
        id: 'authenticity',
        label: 'Recruiter & Domain Authenticity',
        score: authenticityScore,
        weight: '30%',
        status: authenticityScore >= 80 ? 'Verified Signals' : authenticityScore >= 50 ? 'Unverified' : 'High Risk',
        description:
          authenticityScore >= 80
            ? 'Corporate domain alignment and professional recruiting workflow detected.'
            : authenticityScore >= 50
            ? 'Limited domain verification or moderate urgency phrasing present.'
            : 'Free webmail domain, off-platform Telegram/WhatsApp ask, or high-pressure urgency.'
      }
    ];

    const hasIndiaContext = /(?:₹|rs\.?|inr|lpa|aadhaar|upi|gpay|phonepe|paytm|bengaluru|bangalore|mumbai|delhi|hyderabad|pune|india|\+91)/i.test(
      cleanText
    );
    const checklist = buildChecklist(verdict.key, uniqueFlags, {
      text: cleanText,
      companyName: companyName.trim(),
      hasIndiaContext,
      hasFreeEmail: uniqueFlags.some((f) => f.ruleId === 'free-webmail-domain'),
      hasFeeAsk: uniqueFlags.some((f) => f.ruleId === 'upfront-fee' || f.ruleId === 'informal-payment-rails'),
      hasGhostSignals: uniqueFlags.some(
        (f) => f.ruleId === 'evergreen-reposted' || f.ruleId === 'experience-contradiction'
      )
    });

    const criticalCount = uniqueFlags.filter((f) => f.severity === 'critical').length;
    const warningCount = uniqueFlags.filter((f) => f.severity === 'warning').length;

    return {
      analyzedAt: new Date().toISOString(),
      engineMode: 'Local Deterministic NLP Engine',
      companyName: companyName.trim(),
      recruiterEmail: recruiterEmail.trim(),
      rawText: cleanText,
      wordCount,
      overallScore,
      verdict,
      subScores,
      flags: uniqueFlags,
      inlineFlagSpans,
      inlinePositiveSpans,
      positives,
      checklist,
      stats: {
        criticalCount,
        warningCount,
        positiveCount: positives.length
      },
      detectedDomains: domainAudit.foundEmails
    };
  }

  /**
   * Formats a clean plain-text Audit Report summary for clipboard export.
   */
  function formatSafetyReport(result) {
    if (!result) return '';
    const toTag = (id) => String(id || 'FLAG').replace(/[^a-z0-9]+/gi, '_').toUpperCase();
    const lines = [
      'GHOSTCHECK AUDIT REPORT',
      '----------------------------------------',
      `Score:      ${result.overallScore}/100`,
      `Verdict:    ${result.verdict.label}`,
      `Summary:    ${result.verdict.summary}`,
      result.companyName ? `Company:    ${result.companyName}` : null,
      result.recruiterEmail ? `Contact:    ${result.recruiterEmail}` : null,
      `Engine:     ${result.engineMode}`,
      `Timestamp:  ${new Date(result.analyzedAt).toLocaleString()}`,
      '',
      'SUB-SCORES',
      ...result.subScores.map((s) => `- ${s.label}: ${s.score}/100 (${s.status})`),
      '',
      'FLAGGED RISKS',
      ...(result.flags.length
        ? result.flags.map(
            (f, i) =>
              `${i + 1}. [${toTag(f.ruleId)}] ${f.title}\n   Phrase: "${f.phrase}"\n   Reason: ${f.explanation}`
          )
        : ['- None detected.']),
      '',
      ...(result.aiInsight
        ? ['GEMINI SECOND OPINION', result.aiInsight.summary, '']
        : []),
      'VERIFICATION CHECKLIST',
      ...result.checklist.map((item) => `[ ] ${item.text}`)
    ].filter((l) => l !== null);

    return lines.join('\n');
  }

  /**
   * Quick live email domain hint for the Recruiter Email input field.
   */
  function classifyQuickDomain(input) {
    const val = (input || '').trim().toLowerCase();
    if (!val) return null;
    const match = val.match(/@([a-z0-9.-]+\.[a-z]{2,})$/) || val.match(/^([a-z0-9.-]+\.[a-z]{2,})$/);
    if (!match) return null;
    const domain = match[1];
    if (FREE_EMAIL_DOMAINS.includes(domain)) {
      return { tone: 'crimson', label: `Free webmail (@${domain})` };
    }
    if (SUSPICIOUS_TLDS.some((t) => domain.endsWith(t))) {
      return { tone: 'crimson', label: `High-risk TLD (${domain})` };
    }
    if (/(?:careers|hiring|jobs|hr)[^.]*\./i.test(domain) && /-/.test(domain)) {
      return { tone: 'amber', label: `Verify hyphenated domain (${domain})` };
    }
    return { tone: 'emerald', label: `Corporate domain (@${domain})` };
  }

  global.GhostCheckEngine = {
    analyzeJobPosting,
    formatSafetyReport,
    classifyQuickDomain
  };
})(window);
