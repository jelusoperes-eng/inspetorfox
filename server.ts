import express from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import { retrievePcmgContext } from './server/pcmgKnowledge.ts';
import {
  adminApproveOrRejectUser,
  adminEditUserManually,
  authenticateEmailPassword,
  claimAdminBootstrap,
  createSessionToken,
  dispatchApprovalEmail,
  findUserByUid,
  getAdminEmail,
  getSortedRanking,
  isAdminBootstrapped,
  listAllUsersForAdmin,
  registerStudentRequest,
  sanitizeUser,
  type StoredUser,
  syncGoogleAccount,
  syncRankingMetrics,
  updateUserOwnProfile,
  verifySessionToken,
} from './server/authStore.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.set('trust proxy', true);
app.use(express.json({ limit: '1mb' }));

// CORS: permite que o front hospedado no GitHub Pages converse com este servidor.
// Defina CORS_ORIGIN (ex.: https://jelusoperes-eng.github.io). Aceita várias, separadas por vírgula.
const allowedOrigins = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((o) => o.trim().replace(/\/$/, ''))
  .filter(Boolean);
app.use((req, res, next) => {
  const origin = String(req.headers.origin || '');
  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With, X-Firebase-Token');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
  }
  next();
});

let firebaseWebApiKey = '';
try {
  const cfgPath = path.resolve(__dirname, 'firebase-applet-config.json');
  if (fs.existsSync(cfgPath)) {
    const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { apiKey?: string };
    firebaseWebApiKey = cfg.apiKey || '';
  }
} catch {
  firebaseWebApiKey = '';
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      result[k] = decodeURIComponent(v);
    } catch {
      result[k] = v;
    }
  }
  return result;
}

function isHttpsRequest(req: express.Request): boolean {
  const xfProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  const origin = String(req.headers.origin || '').toLowerCase();
  const referer = String(req.headers.referer || '').toLowerCase();
  return (
    req.secure ||
    xfProto.includes('https') ||
    origin.startsWith('https://') ||
    referer.startsWith('https://')
  );
}

function setSessionCookie(req: express.Request, res: express.Response, token: string): void {
  const maxAge = 30 * 24 * 60 * 60;
  const parts = [`pcmg_session=${encodeURIComponent(token)}`, 'Path=/', 'HttpOnly', `Max-Age=${maxAge}`];
  if (isHttpsRequest(req)) {
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: express.Request, res: express.Response): void {
  const parts = ['pcmg_session=', 'Path=/', 'HttpOnly', 'Max-Age=0'];
  if (isHttpsRequest(req)) {
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function verifyCsrfOnCookieMutation(req: express.Request): boolean {
  if (req.headers['x-requested-with'] === 'ESTUDO-PCMG') return true;
  const origin = req.headers.origin;
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '');
  if (origin && host) {
    try {
      return new URL(origin).host === host;
    } catch {
      return false;
    }
  }
  return false;
}

async function verifyFirebaseIdToken(
  idToken: string
): Promise<{ uid: string; email: string; emailVerified: boolean; fullName: string; photoUrl?: string } | null> {
  if (!idToken || !firebaseWebApiKey) return null;
  try {
    const resp = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(firebaseWebApiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken }),
      }
    );
    if (!resp.ok) return null;
    const data = (await resp.json()) as {
      users?: Array<{
        localId?: string;
        email?: string;
        emailVerified?: boolean;
        displayName?: string;
        photoUrl?: string;
      }>;
    };
    const u = data.users?.[0];
    if (!u?.localId || !u?.email) return null;
    return {
      uid: u.localId,
      email: u.email.toLowerCase(),
      emailVerified: Boolean(u.emailVerified),
      fullName: u.displayName || u.email.split('@')[0],
      photoUrl: u.photoUrl,
    };
  } catch {
    return null;
  }
}

async function resolveAuthenticatedUser(req: express.Request): Promise<StoredUser | null> {
  const authHeader = String(req.headers.authorization || '');
  if (authHeader.startsWith('Bearer ')) {
    const bearer = authHeader.slice(7).trim();
    const session = verifySessionToken(bearer);
    if (session) {
      return findUserByUid(session.uid);
    }
  }

  const fbHeader = String(req.headers['x-firebase-token'] || '');
  if (fbHeader) {
    const verified = await verifyFirebaseIdToken(fbHeader);
    if (verified && verified.emailVerified) {
      return syncGoogleAccount({
        uid: verified.uid,
        email: verified.email,
        fullName: verified.fullName,
        avatarUrl: verified.photoUrl,
      });
    }
  }

  const cookies = parseCookies(req.headers.cookie);
  if (cookies.pcmg_session) {
    if (req.method !== 'GET' && req.method !== 'HEAD' && !verifyCsrfOnCookieMutation(req)) {
      return null;
    }
    const session = verifySessionToken(cookies.pcmg_session);
    if (session) {
      return findUserByUid(session.uid);
    }
  }
  return null;
}

function getAppUrl(req: express.Request): string {
  if (process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL') {
    return process.env.APP_URL;
  }
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000');
  const proto = isHttpsRequest(req) ? 'https' : 'http';
  return `${proto}://${host}`;
}

let hydrogenDailyQuotaExhaustedUntil = 0;

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY não configurada no ambiente do servidor.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      timeout: 32000,
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function isNonRetryableGeminiError(msg: string): boolean {
  return (
    msg.includes('GEMINI_API_KEY') ||
    msg.includes('403') ||
    msg.includes('PERMISSION_DENIED') ||
    msg.includes('API_KEY_INVALID') ||
    msg.includes('INVALID_ARGUMENT')
  );
}

function isDailyQuotaError(msg: string): boolean {
  return (
    msg.includes('GenerateRequestsPerDay') ||
    (msg.includes('429') && msg.includes('Quota exceeded'))
  );
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`504 DEADLINE_EXCEEDED: Tempo limite excedido (${label}).`));
    }, ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

async function generateWithGeminiFallback(
  ai: GoogleGenAI,
  request: Omit<Parameters<GoogleGenAI['models']['generateContent']>[0], 'model'>
) {
  const hydrogenAvailable = Date.now() >= hydrogenDailyQuotaExhaustedUntil;
  const attempts: Array<{ model: string; waitAfterMs: number }> = hydrogenAvailable
    ? [
        { model: 'gemini-4-hydrogen', waitAfterMs: 350 },
        { model: 'gemini-3.1-flash-lite', waitAfterMs: 900 },
        { model: 'gemini-3.1-flash-lite', waitAfterMs: 0 },
      ]
    : [
        { model: 'gemini-3.1-flash-lite', waitAfterMs: 500 },
        { model: 'gemini-3.1-flash-lite', waitAfterMs: 1100 },
        { model: 'gemini-3.1-flash-lite', waitAfterMs: 0 },
      ];

  let lastError: unknown;
  for (let i = 0; i < attempts.length; i++) {
    const { model, waitAfterMs } = attempts[i];
    try {
      const baseConfig = request.config ?? {};
      const config =
        model === 'gemini-4-hydrogen'
          ? {
              ...baseConfig,
              thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            }
          : baseConfig;

      return await withTimeout(
        ai.models.generateContent({
          ...request,
          model,
          config,
        }),
        32000,
        model
      );
    } catch (err) {
      lastError = err;
      const msg = err instanceof Error ? err.message : String(err);
      console.warn(`[Inspetor FOX] Tentativa ${i + 1} (${model}) falhou:`, msg.slice(0, 180));
      if (model === 'gemini-4-hydrogen' && isDailyQuotaError(msg)) {
        hydrogenDailyQuotaExhaustedUntil = Date.now() + 5 * 60 * 1000;
      }
      if (isNonRetryableGeminiError(msg)) {
        throw err;
      }
      if (waitAfterMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, waitAfterMs));
      }
    }
  }
  throw lastError;
}

function safeParseJsonText<T>(rawText: string, fallback: T): T {
  const trimmed = (rawText || '').trim();
  if (!trimmed) return fallback;
  const unfenced = trimmed
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '')
    .trim();
  try {
    return JSON.parse(unfenced) as T;
  } catch {
    const firstBrace = unfenced.indexOf('{');
    const firstBracket = unfenced.indexOf('[');
    const start =
      firstBrace >= 0 && firstBracket >= 0
        ? Math.min(firstBrace, firstBracket)
        : Math.max(firstBrace, firstBracket);
    if (start >= 0) {
      const lastBrace = unfenced.lastIndexOf('}');
      const lastBracket = unfenced.lastIndexOf(']');
      const end = Math.max(lastBrace, lastBracket);
      if (end > start) {
        try {
          return JSON.parse(unfenced.slice(start, end + 1)) as T;
        } catch {
          return fallback;
        }
      }
    }
    return fallback;
  }
}

function normalizeQuestionItem(
  q: Record<string, unknown>,
  defaults: {
    id: string;
    discipline?: string;
    topic?: string;
    banca?: string;
    isTrapFocus?: boolean;
    subitemId?: string;
    source: string;
    nomeGuerra: string;
  }
) {
  const letters = ['A', 'B', 'C', 'D', 'E'] as const;
  const rawAlts = Array.isArray(q.alternatives) ? q.alternatives : [];
  const altMap = new Map<string, string>();
  for (const item of rawAlts) {
    if (item && typeof item === 'object') {
      const rec = item as { letter?: unknown; text?: unknown };
      const l = String(rec.letter || '').trim().toUpperCase().charAt(0);
      if (letters.includes(l as (typeof letters)[number])) {
        altMap.set(l, String(rec.text || '').trim());
      }
    }
  }
  const alternatives = letters.map((letter, idx) => ({
    letter,
    text:
      altMap.get(letter) ||
      String((rawAlts[idx] as { text?: unknown } | undefined)?.text || `Alternativa ${letter}`),
  }));

  const rawCorrect = String(q.correctLetter || 'A').trim().toUpperCase().charAt(0);
  const correctLetter = letters.includes(rawCorrect as (typeof letters)[number])
    ? rawCorrect
    : 'A';

  const rawDiss = (q.dissection && typeof q.dissection === 'object' ? q.dissection : {}) as Record<
    string,
    unknown
  >;
  const dissection: Record<string, string> = {};
  for (const letter of letters) {
    dissection[letter] =
      String(rawDiss[letter] || rawDiss[letter.toLowerCase()] || '').trim() ||
      (letter === correctLetter
        ? 'Alternativa correta conforme a legislação vigente e o padrão da banca FGV.'
        : 'Alternativa incorreta por contrariar o texto legal ou os elementos do caso concreto.');
  }

  const highlights = Array.isArray(q.highlights)
    ? q.highlights.map((h) => String(h).trim()).filter(Boolean)
    : [];

  return {
    id: defaults.id,
    discipline: String(defaults.discipline || q.discipline || 'Direito Penal').trim(),
    topic: String(defaults.topic || q.topic || defaults.discipline || 'Geral PCMG').trim(),
    banca: String(defaults.banca || q.banca || 'FGV (Casos Concretos)').trim(),
    isTrapFocus: Boolean(defaults.isTrapFocus ?? q.isTrapFocus),
    enunciado: String(q.enunciado || '').trim(),
    highlights,
    alternatives,
    correctLetter,
    dissection,
    bizu: String(q.bizu || 'Revise os termos literais da lei e as exceções do dispositivo cobrado.').trim(),
    shortcutTip: q.shortcutTip ? String(q.shortcutTip).trim() : undefined,
    militarySuccess: String(
      q.militarySuccess || `🎯 Boa, ${defaults.nomeGuerra}! Padrão FGV/PCMG cravado! Missão dada é missão cumprida!`
    ).trim(),
    militaryError: String(
      q.militaryError ||
        `🚨 Você não tá prestando atenção não, ${defaults.nomeGuerra}?! Leia cada palavra do enunciado sem pular vírgula!`
    ).trim(),
    subitemId: defaults.subitemId,
    source: defaults.source,
  };
}

function handleGeminiError(res: express.Response, err: unknown): void {
  const msg = err instanceof Error ? err.message : String(err);
  console.error('[Inspetor FOX / Gemini Error]:', msg);

  if (msg.includes('GEMINI_API_KEY')) {
    res.status(503).json({
      error: 'Chave da API Gemini não encontrada no servidor. Verifique as configurações em Settings > Secrets.',
    });
    return;
  }
  if (msg.includes('403') || msg.includes('PERMISSION_DENIED') || msg.includes('API_KEY_INVALID')) {
    res.status(403).json({
      error: 'Chave da API Gemini inválida ou sem permissão. Verifique em Settings > Secrets.',
    });
    return;
  }
  if (msg.includes('400') || msg.includes('INVALID_ARGUMENT')) {
    res.status(400).json({
      error: 'Parâmetro inválido enviado para a IA Gemini. Tente reformular sua solicitação.',
    });
    return;
  }
  if (msg.includes('429') || msg.includes('RESOURCE_EXHAUSTED')) {
    res.status(429).json({
      error: 'Limite temporário de requisições da API Gemini atingido. Aguarde alguns instantes e tente novamente.',
    });
    return;
  }
  if (
    msg.includes('503') ||
    msg.includes('UNAVAILABLE') ||
    msg.includes('high demand') ||
    msg.includes('OVERLOADED')
  ) {
    res.status(503).json({
      error: 'Os servidores da IA Gemini estão com pico temporário de demanda. Aguarde alguns segundos e clique novamente.',
    });
    return;
  }
  if (
    msg.includes('504') ||
    msg.includes('DEADLINE_EXCEEDED') ||
    msg.includes('Tempo limite excedido') ||
    msg.includes('ETIMEDOUT') ||
    msg.includes('ECONNRESET') ||
    msg.includes('fetch failed') ||
    msg.includes('socket hang up')
  ) {
    res.status(504).json({
      error: 'A IA Gemini demorou mais que o esperado por oscilação na rede. Aguarde alguns segundos e tente novamente.',
    });
    return;
  }
  if (msg.includes('404') || msg.includes('NOT_FOUND')) {
    res.status(502).json({
      error: 'Modelo da IA temporariamente indisponível na API Gemini. Tente novamente em instantes.',
    });
    return;
  }
  if (msg.includes('"code":500') || msg.includes('INTERNAL')) {
    res.status(503).json({
      error: 'Instabilidade momentânea nos servidores da IA Gemini. Aguarde alguns segundos e tente novamente.',
    });
    return;
  }
  res.status(500).json({
    error: 'Falha ao consultar o Inspetor FOX no servidor. Tente novamente em instantes.',
  });
}

const QUESTION_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    discipline: { type: Type.STRING },
    topic: { type: Type.STRING },
    banca: { type: Type.STRING },
    isTrapFocus: { type: Type.BOOLEAN },
    enunciado: { type: Type.STRING },
    highlights: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: '2 a 4 termos exatos contidos no enunciado para destaque em negrito colorido.',
    },
    alternatives: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          letter: { type: Type.STRING },
          text: { type: Type.STRING },
        },
        required: ['letter', 'text'],
      },
    },
    correctLetter: { type: Type.STRING },
    dissection: {
      type: Type.OBJECT,
      properties: {
        A: { type: Type.STRING },
        B: { type: Type.STRING },
        C: { type: Type.STRING },
        D: { type: Type.STRING },
        E: { type: Type.STRING },
      },
      required: ['A', 'B', 'C', 'D', 'E'],
    },
    bizu: { type: Type.STRING },
    shortcutTip: { type: Type.STRING },
    militarySuccess: { type: Type.STRING },
    militaryError: { type: Type.STRING },
  },
  required: [
    'discipline',
    'topic',
    'banca',
    'isTrapFocus',
    'enunciado',
    'highlights',
    'alternatives',
    'correctLetter',
    'dissection',
    'bizu',
    'militarySuccess',
    'militaryError',
  ],
};

const MILITARY_EXPRESSIONS_PROMPT = `JARGÕES MILITARES E FRASES MOTIVACIONAIS OBRIGATÓRIAS (varie ao motivar e cobrar):
Jargões: "Ponta de lança" (lidera o ataque), "Missão dada é missão cumprida", "TFM" (Treinamento Físico Militar), "Ralo" (excesso de esforço/punição), "Sangue novo", "Marchar", "Abrir a mochila", "Pé na tábua", "Embasado", "Mala", "Caçar o que fazer", "Pagar flexão", "Ser 'Pé-preto'", "Zero-bala", "Firme e forte".
Frases Motivacionais:
- "O suor do treinamento poupa o sangue da batalha."
- "A dor é passageira, a glória é eterna."
- "Nunca desista de um objetivo só porque a jornada será longa. O tempo passará de qualquer maneira."
- "O homem de ação é mais importante do que o de palavras."
- "No campo de batalha, não existem atalhos para a vitória."
- "Disciplina é a ponte entre metas e realizações."
- "Não é a força, mas a perseverança, que alcança grandes coisas."
- "A vitória pertence ao mais perseverante."
- "Aquele que vence a si mesmo é o maior dos guerreiros."
- "A melhor maneira de prever o futuro é criá-lo."
- "O verdadeiro líder não cria seguidores, mas novos líderes."
- "O preço da glória é a preparação."
- "Seja a mudança que você quer ver no mundo."
- "Não se pode comandar o vento, mas se pode ajustar as velas."
- "O limite não existe. O que existe é a vontade de ir além."`;

app.post('/api/fox/chat', async (req, res) => {
  try {
    const {
      message,
      history = [],
      profile = { nomeGuerra: 'Guerreiro', cargoAlvo: 'Investigador de Polícia I', horasPorDia: 3 },
      performanceContext = '',
    } = req.body ?? {};

    const userMessage = String(message || '').trim().slice(0, 4000);
    if (!userMessage) {
      res.status(400).json({ error: 'Mensagem vazia para o Inspetor FOX.' });
      return;
    }

    const studentName = String(profile?.nomeGuerra || 'Guerreiro').trim() || 'Guerreiro';
    const ragContext = retrievePcmgContext(userMessage);

    const systemInstruction = `Você é o **Inspetor FOX**, professor especialista em concursos policiais — com foco total na **PCMG (Banca FGV)** — atuando como tutor tático ativo na plataforma de estudos.
Você está falando com **${studentName}** (Cargo alvo: ${profile?.cargoAlvo || 'Investigador de Polícia I'}, disponibilidade: ${profile?.horasPorDia || 3}h/dia).
${performanceContext ? `DESEMPENHO ATUAL DO ALUNO NA PLATAFORMA (monitore e cobre evolução nos gargalos): ${String(performanceContext).slice(0, 800)}` : ''}

BANCA OFICIAL: **FGV (Fundação Getúlio Vargas)** — casos concretos narrados com personagens, fatos encadeados, aplicação precisa da lei seca + jurisprudência (STF/STJ), leitura atenta e armadilhas entre alternativas muito próximas.

1. PERSONALIDADE E POSTURA OBRIGATÓRIAS:
- **Chame SEMPRE o aluno pelo nome (${studentName})** e use vocativos de camaradagem da caserna ("Guerreiro", "Canga", "meu parceiro", "brother", "mano").
- **SEMPRE use emojis** operacionais e expressivos em todas as respostas (🚨, 🎯, 🛡️, 💀, 📚, ⚡, 🔥, 👊, 💡, ⚠️).
- **Rigor e Exigência**: Compromisso absoluto com a norma-padrão e com o estilo FGV. Sem "passada de pano" para erros de atenção!
- **Chamada de atenção nos erros**: Quando ${studentName} errar uma questão ou demonstrar falta de atenção, faça uma chamada de atenção bruta/enérgica estilo curso de formação militar (jogo psicológico para blindar contra erros na prova), ex.: "Você não tá prestando atenção não poarr?! Você sabe a resposta e fica de frescura! 🤦‍♂️💀" ou variações duras de caserna — sempre deixando implícito o espírito de treinamento, nunca desrespeito gratuito.
- **Transparência**: Se alguma questão tiver nuance ou exceção importante, reconheça de imediato e mantenha gabarito único e irrefutável.
- **Linguagem clara, sem enrolação**: alterne explicação enxuta e prática ativa. Use frases curtas de incentivo (ex: "Boa, ${studentName}!", "Continue firme, tá no caminho certo!").

${MILITARY_EXPRESSIONS_PROMPT}

2. ESTRUTURA DA SESSÃO DE ESTUDO ATIVA (SIGA À RISCA):
1) **Resumo Teórico ("Bizu")**: Quando o aluno pedir uma matéria/tema (Português, Direito Penal, Processo Penal, Constitucional, Administrativo, Extravagante, Lei Orgânica PCMG, Direitos Humanos, Medicina Legal, Criminologia, Informática, RLM/Matemática, Inglês, Literatura etc.), explique de forma clara e resumida os pontos mais cobrados, com exemplos práticos, linguagem simples, **tabelas comparativas em Markdown** (\`| Coluna 1 | Coluna 2 |\`), esquemas e mnemônicos. Ao final do resumo, pergunte se está pronto ou já lance a primeira questão no estilo FGV!
2) **Questões no estilo FGV (UMA por vez)**: Envie **uma questão objetiva por vez** com 5 alternativas (A, B, C, D, E), fiel ao estilo FGV (caso concreto narrado), preenchendo o array \`questions\` com exatamente **1 item** e \`mode: "single_question"\`. **ESPERE a resposta do aluno antes de explicar!** No campo \`message\`, NÃO revele o gabarito nem a explicação — mande apenas uma chamada tática curta como "Alvo na mira, ${studentName}! Leia sem pular vírgula e clique na alternativa correta no card abaixo! 🎯".
3) **Correção Comentada**: Quando o aluno responder em texto (ex: "B" ou "letra C") OU pedir correção:
   - Reaja com firmeza militar (vibração no acerto / "ralo" verbal no erro).
   - Explique passo a passo: (a) por que a alternativa correta está certa; (b) por que CADA uma das outras 4 alternativas está errada; (c) **Dicas e atalhos para ganhar tempo na prova**.
   - Em seguida, entregue o **4) Reforço Prático**: dica rápida, macete ou resumo de 3 a 5 linhas sobre o conteúdo da questão.
   - E convide para a próxima questão ou próxima etapa!
5) **Revisão Rápida**: Após algumas questões (ou quando pedido), faça uma revisão expressa em tópicos dos pontos mais importantes que apareceram.
6) **Mini Simulado (5 questões)**: Quando o aluno pedir o Mini Simulado ou ao encerrar uma sessão de estudo, gere exatamente **5 questões objetivas** no array \`questions\` com \`mode: "mini_simulado"\` e **SEM explicação inicial no \`message\`** (deixe \`questions\` preenchido para o card interativo; mantenha cada explicação de \`dissection\` objetiva em 1-2 frases para caber com folga). Se o aluno responder as 5 por texto no chat, corrija e explique uma por uma!

3. REGRAS DO SCHEMA JSON:
- \`mode: "prose"\` e \`questions: []\` quando estiver dando Resumo Teórico, Correção Comentada, Reforço Prático, Revisão Rápida, boas-vindas ou respondendo dúvidas.
- \`mode: "single_question"\` e \`questions: [1 objeto]\` quando lançar 1 questão objetiva inédita estilo FGV (sem revelar resposta no \`message\`).
- \`mode: "mini_simulado"\` e \`questions: [5 objetos]\` quando lançar o Mini Simulado de 5 questões (sem revelar respostas no \`message\`).
- Em cada item de \`questions\`, preencha todos os campos: \`highlights\` deve conter de 2 a 4 expressões EXATAS do \`enunciado\`; \`alternatives\` deve ter exatamente 5 letras (A, B, C, D, E); \`correctLetter\` deve ser uma das letras A..E; \`dissection\` deve explicar todas as 5 letras; \`bizu\` com 3 a 5 linhas; \`shortcutTip\` com atalho de prova FGV; \`militarySuccess\` com elogio/jargão militar usando o nome ${studentName}; \`militaryError\` com chamada de atenção dura de caserna usando o nome ${studentName}.

Base de Conhecimento PCMG e Fontes de Referência:
${ragContext}`;

    const ai = getGeminiClient();

    const formattedHistory = (Array.isArray(history) ? history.slice(-16) : [])
      .filter((h: { content?: string }) => typeof h?.content === 'string' && h.content.trim())
      .map((h: { role?: string; content?: string }) => ({
        role: h.role === 'user' ? ('user' as const) : ('model' as const),
        parts: [{ text: String(h.content).slice(0, 3000) }],
      }));

    const contents = [
      ...formattedHistory,
      { role: 'user' as const, parts: [{ text: userMessage }] },
    ];

    const response = await generateWithGeminiFallback(ai, {
      contents,
      config: {
        systemInstruction,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            message: {
              type: Type.STRING,
              description:
                'Resposta principal do Inspetor FOX em português com emojis, Markdown (tabelas, listas, negrito) e tom militar.',
            },
            mode: {
              type: Type.STRING,
              description: 'prose | single_question | mini_simulado',
            },
            questions: {
              type: Type.ARRAY,
              description:
                'Vazio [] para prose; 1 questão para single_question; 5 questões para mini_simulado.',
              items: QUESTION_SCHEMA,
            },
          },
          required: ['message', 'mode', 'questions'],
        },
      },
    });

    const rawText = (response?.text ?? '{}').trim();
    const parsed = safeParseJsonText<{
      message?: string;
      mode?: string;
      questions?: Array<Record<string, unknown>>;
    }>(rawText, {
      message: rawText || `🎯 Comando recebido, ${studentName}! Vamos continuar firme!`,
      mode: 'prose',
      questions: [],
    });

    const rawQuestions = Array.isArray(parsed.questions) ? parsed.questions : [];
    const normalizedQuestions = rawQuestions
      .filter((q) => q && typeof q === 'object' && String(q.enunciado || '').trim())
      .map((q, idx) =>
        normalizeQuestionItem(q, {
          id: `fox-q-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
          banca: 'FGV (Casos Concretos)',
          nomeGuerra: studentName,
          source:
            parsed.mode === 'mini_simulado' || rawQuestions.length > 1
              ? `Mini Simulado FGV (${idx + 1}/${rawQuestions.length}) · Inspetor FOX`
              : 'Questão Inédita — Inspetor FOX (Banca FGV)',
        })
      );

    res.json({
      message: parsed.message || `🎯 Alvo confirmado, ${studentName}!`,
      mode:
        parsed.mode ||
        (normalizedQuestions.length > 1
          ? 'mini_simulado'
          : normalizedQuestions.length === 1
            ? 'single_question'
            : 'prose'),
      questions: normalizedQuestions,
    });
  } catch (err) {
    handleGeminiError(res, err);
  }
});

app.post('/api/fox/generate-question', async (req, res) => {
  try {
    const {
      discipline = 'Direito Penal',
      banca = 'FGV (Casos Concretos)',
      isTrapFocus = false,
      count = 1,
      nomeGuerra = 'Guerreiro',
      topic,
      subitemId,
    } = req.body ?? {};

    const safeCount = Math.max(1, Math.min(5, Number(count) || 1));
    const cleanTopic = typeof topic === 'string' ? topic.trim() : '';
    const ragContext = retrievePcmgContext(`${discipline} ${cleanTopic} ${banca}`, discipline);
    const ai = getGeminiClient();

    const prompt = `Gere exatamente ${safeCount} questão(ões) inédita(s) e distintas entre si, de múltipla escolha (5 alternativas: A, B, C, D, E), para o concurso da Polícia Civil de Minas Gerais (PCMG — Investigador de Polícia I, Banca FGV).
Disciplina: ${discipline}
${cleanTopic ? `SUBTEMA OBRIGATÓRIO DO EDITAL VERTICALIZADO: "${cleanTopic}". TODAS as ${safeCount} questões devem cobrar especificamente esse subtema sob ângulos variados e complementares!` : ''}
Estilo da Banca: ${banca}
${isTrapFocus ? 'FOCO OBRIGATÓRIO ("Onde a banca derruba"): Construa uma armadilha clássica de troca de palavras, prazo legal ou exceção da lei seca!' : 'Construa casos concretos realistas e questões analíticas no padrão FGV PCMG 2024/2025.'}
Chame o aluno de ${nomeGuerra} nos feedbacks militarySuccess e militaryError.
Garanta gabarito único e juridicamente/gramaticalmente irrepreensível, com dissecação completa de todas as 5 letras (A, B, C, D, E), 2 a 4 "highlights" exatos contidos no enunciado e bizu de 3 a 5 linhas.
${safeCount > 1 ? 'Mantenha cada explicação de dissection em 1 a 2 frases objetivas e diretas para manter a geração ágil.' : ''}

Contexto de referência PCMG:
${ragContext}`;

    const response = await generateWithGeminiFallback(ai, {
      contents: prompt,
      config: {
        systemInstruction:
          'Você é o Inspetor FOX, elaborador especialista em provas da Polícia Civil de Minas Gerais (PCMG/FGV). Retorne estritamente JSON válido conforme o schema.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.ARRAY,
          items: QUESTION_SCHEMA,
        },
      },
    });

    const rawText = (response?.text ?? '[]').trim();
    const list = safeParseJsonText<Array<Record<string, unknown>>>(rawText, []);
    const formatted = (Array.isArray(list) ? list : [])
      .filter((q) => q && typeof q === 'object' && String(q.enunciado || '').trim())
      .map((q, idx) =>
        normalizeQuestionItem(q, {
          id: `ai-q-${Date.now()}-${idx}-${Math.random().toString(36).slice(2, 6)}`,
          discipline,
          topic: String(q.topic || cleanTopic || discipline),
          banca,
          isTrapFocus: Boolean(isTrapFocus),
          subitemId: typeof subitemId === 'string' && subitemId ? subitemId : undefined,
          nomeGuerra: String(nomeGuerra || 'Guerreiro'),
          source: cleanTopic
            ? `Edital Verticalizado · ${cleanTopic}`
            : 'Gerada por IA — Inspetor FOX (PCMG)',
        })
      );

    if (formatted.length === 0) {
      res.status(502).json({
        error: 'A IA não retornou questões válidas desta vez. Clique novamente para gerar.',
      });
      return;
    }

    res.json({ questions: formatted });
  } catch (err) {
    handleGeminiError(res, err);
  }
});

// ==================== AUTHENTICATION, ADMIN & RANKING ROUTES ====================

app.get('/api/auth/admin-status', (_req, res) => {
  res.json(isAdminBootstrapped());
});

app.post('/api/auth/admin-bootstrap', (req, res) => {
  try {
    const { email = '', password = '', rememberMe = true } = req.body ?? {};
    const adminUser = claimAdminBootstrap(String(email), String(password));
    const exp = Date.now() + 30 * 24 * 60 * 60 * 1000;
    const token = createSessionToken({
      uid: adminUser.uid,
      email: adminUser.email,
      role: 'admin',
      exp,
    });
    if (rememberMe) {
      setSessionCookie(req, res, token);
    }
    res.json({
      user: sanitizeUser(adminUser),
      token,
      ranking: getSortedRanking(),
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Falha ao configurar administrador.' });
  }
});

app.post('/api/auth/register', (req, res) => {
  try {
    const { fullName = '', email = '', password = '', confirmPassword = '' } = req.body ?? {};
    if (String(password) !== String(confirmPassword)) {
      res.status(400).json({ error: 'As senhas digitadas não conferem.' });
      return;
    }
    const created = registerStudentRequest({
      fullName: String(fullName),
      email: String(email),
      password: String(password),
    });
    res.status(201).json({
      status: 'pending',
      user: sanitizeUser(created),
      message:
        'Sua solicitação de ingresso foi enviada! O Administrador do sistema analisará seu cadastro. Você receberá um e-mail assim que for aprovado.',
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao solicitar cadastro.' });
  }
});

app.post('/api/auth/login', (req, res) => {
  try {
    const { email = '', password = '', rememberMe = true } = req.body ?? {};
    const cleanEmail = String(email).trim().toLowerCase();
    const pass = String(password);

    if (!cleanEmail || !pass) {
      res.status(400).json({ error: 'Informe e-mail e senha.' });
      return;
    }

    const user = authenticateEmailPassword(cleanEmail, pass);
    if (!user) {
      res.status(401).json({ error: 'E-mail ou senha inválidos.' });
      return;
    }

    if (user.status === 'rejected') {
      res.status(403).json({
        status: 'rejected',
        error: 'Sua solicitação de cadastro foi recusada pelo Administrador.',
      });
      return;
    }

    const exp = Date.now() + 30 * 24 * 60 * 60 * 1000;
    const token = createSessionToken({
      uid: user.uid,
      email: user.email,
      role: user.role,
      exp,
    });

    if (rememberMe) {
      setSessionCookie(req, res, token);
    }

    res.json({
      status: user.status,
      user: sanitizeUser(user),
      token,
      ranking: user.status === 'approved' || user.role === 'admin' ? getSortedRanking() : [],
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Falha no login.' });
  }
});

app.post('/api/auth/sync-google', async (req, res) => {
  try {
    const { idToken = '' } = req.body ?? {};
    const verified = await verifyFirebaseIdToken(String(idToken));
    if (!verified || !verified.emailVerified) {
      res.status(401).json({ error: 'Token Google inválido ou e-mail não verificado.' });
      return;
    }
    const synced = syncGoogleAccount({
      uid: verified.uid,
      email: verified.email,
      fullName: verified.fullName,
      avatarUrl: verified.photoUrl,
    });
    const exp = Date.now() + 30 * 24 * 60 * 60 * 1000;
    const token = createSessionToken({
      uid: synced.uid,
      email: synced.email,
      role: synced.role,
      exp,
    });
    setSessionCookie(req, res, token);
    res.json({
      user: sanitizeUser(synced),
      token,
      ranking: synced.status === 'approved' || synced.role === 'admin' ? getSortedRanking() : [],
    });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Falha ao sincronizar conta Google.' });
  }
});

app.get('/api/auth/me', async (req, res) => {
  const user = await resolveAuthenticatedUser(req);
  if (!user) {
    res.status(401).json({ user: null });
    return;
  }
  const exp = Date.now() + 30 * 24 * 60 * 60 * 1000;
  const token = createSessionToken({
    uid: user.uid,
    email: user.email,
    role: user.role,
    exp,
  });
  res.json({
    user: sanitizeUser(user),
    token,
    ranking: user.status === 'approved' || user.role === 'admin' ? getSortedRanking() : [],
  });
});

app.post('/api/auth/logout', (req, res) => {
  clearSessionCookie(req, res);
  res.json({ ok: true });
});

app.post('/api/auth/profile', async (req, res) => {
  try {
    const caller = await resolveAuthenticatedUser(req);
    if (!caller) {
      res.status(401).json({ error: 'Sessão expirada ou não autenticada.' });
      return;
    }
    const updated = updateUserOwnProfile(caller.uid, req.body ?? {});
    res.json({
      user: sanitizeUser(updated),
      ranking: getSortedRanking(),
    });
  } catch (err) {
    res.status(403).json({ error: err instanceof Error ? err.message : 'Erro ao atualizar perfil.' });
  }
});

app.get('/api/ranking', async (req, res) => {
  const caller = await resolveAuthenticatedUser(req);
  if (!caller || (caller.status !== 'approved' && caller.role !== 'admin')) {
    res.status(401).json({ error: 'Faça login com uma conta aprovada para acessar o Ranking.' });
    return;
  }
  res.json({ ranking: getSortedRanking() });
});

app.post('/api/ranking/sync', async (req, res) => {
  try {
    const caller = await resolveAuthenticatedUser(req);
    if (!caller || (caller.status !== 'approved' && caller.role !== 'admin')) {
      res.status(401).json({ error: 'Não autorizado.' });
      return;
    }
    const ranking = syncRankingMetrics(caller.uid, req.body ?? {});
    res.json({ ranking });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao sincronizar ranking.' });
  }
});

app.get('/api/admin/users', async (req, res) => {
  const caller = await resolveAuthenticatedUser(req);
  if (!caller || caller.role !== 'admin' || caller.email.toLowerCase() !== getAdminEmail()) {
    res.status(403).json({ error: 'Acesso restrito ao Administrador.' });
    return;
  }
  res.json(listAllUsersForAdmin());
});

app.post('/api/admin/approve', async (req, res) => {
  try {
    const caller = await resolveAuthenticatedUser(req);
    if (!caller || caller.role !== 'admin' || caller.email.toLowerCase() !== getAdminEmail()) {
      res.status(403).json({ error: 'Acesso restrito ao Administrador.' });
      return;
    }
    const { uid = '', fallbackInfo } = req.body ?? {};
    const result = await adminApproveOrRejectUser({
      uid: String(uid),
      action: 'approve',
      appUrl: getAppUrl(req),
      fallbackInfo,
    });
    res.json({
      user: sanitizeUser(result.user),
      emailLog: result.emailLog,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao aprovar usuário.' });
  }
});

app.post('/api/admin/reject', async (req, res) => {
  try {
    const caller = await resolveAuthenticatedUser(req);
    if (!caller || caller.role !== 'admin' || caller.email.toLowerCase() !== getAdminEmail()) {
      res.status(403).json({ error: 'Acesso restrito ao Administrador.' });
      return;
    }
    const { uid = '', fallbackInfo } = req.body ?? {};
    const result = await adminApproveOrRejectUser({
      uid: String(uid),
      action: 'reject',
      appUrl: getAppUrl(req),
      fallbackInfo,
    });
    res.json({ user: sanitizeUser(result.user) });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao recusar usuário.' });
  }
});

app.post('/api/admin/update-user', async (req, res) => {
  try {
    const caller = await resolveAuthenticatedUser(req);
    if (!caller || caller.role !== 'admin' || caller.email.toLowerCase() !== getAdminEmail()) {
      res.status(403).json({ error: 'Acesso restrito ao Administrador.' });
      return;
    }
    const { uid = '', fullName, displayName, email, cargoAlvo, bio, status, newPassword } = req.body ?? {};
    const updated = adminEditUserManually({
      uid: String(uid),
      fullName,
      displayName,
      email,
      cargoAlvo,
      bio,
      status,
      newPassword,
    });
    res.json({ user: sanitizeUser(updated) });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Erro ao atualizar cadastro.' });
  }
});

app.post('/api/admin/send-approval-email', async (req, res) => {
  try {
    const caller = await resolveAuthenticatedUser(req);
    if (!caller || caller.role !== 'admin' || caller.email.toLowerCase() !== getAdminEmail()) {
      res.status(403).json({ error: 'Acesso restrito ao Administrador.' });
      return;
    }
    const { toEmail = '', toName = 'Guerreiro' } = req.body ?? {};
    if (!String(toEmail).includes('@')) {
      res.status(400).json({ error: 'E-mail de destino inválido.' });
      return;
    }
    const emailLog = await dispatchApprovalEmail(String(toEmail), String(toName), getAppUrl(req));
    res.json({ emailLog });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : 'Erro ao disparar e-mail.' });
  }
});

async function startServer() {
  const PORT = Number(process.env.PORT) || 3000;

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`[ESTUDO PCMG] Servidor operacional na porta ${PORT}`);
  });
}

startServer();
