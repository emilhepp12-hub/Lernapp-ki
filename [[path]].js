// Nur für Cloudflare Pages
import{api}from'../../worker.js';
export const onRequest=c=>api(c.request,c.env);
