/**
 * SafeCheck Web - Backend (Vercel Serverless)
 * -------------------------------------------------------------
 * Método: POST
 * Entrada: { url: "https://sitio.com" }
 * Llama a Google Web Risk (uris.search) usando la API Key en process.env.WEBRISK_KEY
 * Devuelve: { status: "safe" | "suspicious" | "danger", reasons: string[], threatTypes: string[] }
 */

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ status: 'suspicious', reasons: ['Método no permitido. Usa POST.'], threatTypes: [] });
  }

  try {
    const { url } = req.body || {};
    if (!url || typeof url !== 'string') {
      return res.status(400).json({ status: 'suspicious', reasons: ['Falta parámetro url.'], threatTypes: [] });
    }

    if (!process.env.WEBRISK_KEY) {
      return res.status(500).json({ status: 'suspicious', reasons: ['WEBRISK_KEY no configurada en el entorno.'], threatTypes: [] });
    }

    // Construir llamada a Web Risk (uris.search) con GET y parámetros
    const endpoint = new URL('https://webrisk.googleapis.com/v1/uris:search');
    endpoint.searchParams.set('key', process.env.WEBRISK_KEY);
    endpoint.searchParams.set('uri', url);
    endpoint.searchParams.append('threatTypes', 'MALWARE');
    endpoint.searchParams.append('threatTypes', 'SOCIAL_ENGINEERING');

    const apiResp = await fetch(endpoint.toString(), { method: 'GET' });
    if (!apiResp.ok) {
      const text = await apiResp.text();
      // Devolver estado "suspicious" para que el frontend explique y aplique reglas locales
      return res.status(200).json({ status: 'suspicious', reasons: [`Error Web Risk ${apiResp.status}: ${text}`], threatTypes: [] });
    }

    const data = await apiResp.json();
    const types = Array.isArray(data?.threat?.threatTypes) ? data.threat.threatTypes : [];

    if (types.length > 0) {
      return res.status(200).json({ status: 'danger', reasons: ['Amenaza detectada por Google Web Risk.'], threatTypes: types });
    }

    return res.status(200).json({ status: 'safe', reasons: [], threatTypes: [] });
  } catch (err) {
    return res.status(200).json({ status: 'suspicious', reasons: [String(err)], threatTypes: [] });
  }
}