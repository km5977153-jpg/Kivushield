require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const dns = require("dns").promises;
const net = require("net");
const fs = require("fs");
const path = require("path");
const https = require("https");
const http = require("http");

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "300kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use(rateLimit({ windowMs: 60_000, limit: 120, standardHeaders: true, legacyHeaders: false }));

const DATA_DIR = path.resolve(process.env.DATA_DIR || "./data");
fs.mkdirSync(DATA_DIR, {recursive:true});
const DB_FILE = path.join(DATA_DIR, "store.json");
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const DEFAULT_ADMIN = process.env.ADMIN_PASSWORD || "";
if (SESSION_SECRET.length < 32) console.warn("AVERTISSEMENT: SESSION_SECRET doit contenir au moins 32 caractères.");
if (!DEFAULT_ADMIN || DEFAULT_ADMIN === "ChangeMe-Immediately-2026!") console.warn("AVERTISSEMENT: définissez ADMIN_PASSWORD dans .env avant déploiement.");
let store = { missions:[], findings:[], events:[], adminHash:null, mustChangePassword:true };
if (fs.existsSync(DB_FILE)) {
  try { store = {...store, ...JSON.parse(fs.readFileSync(DB_FILE,"utf8"))}; } catch { console.error("store.json illisible; démarrage avec base vide."); }
}
function save(){ fs.writeFileSync(DB_FILE, JSON.stringify(store,null,2), {mode:0o600}); }
function id(){ return crypto.randomUUID(); }
function logEvent(type, details={}) {
  store.events.push({id:id(), type, details, at:new Date().toISOString()});
  if(store.events.length>5000) store.events=store.events.slice(-5000);
  save();
}
function safeEqual(a,b){
  const aa=Buffer.from(String(a)); const bb=Buffer.from(String(b));
  return aa.length===bb.length && crypto.timingSafeEqual(aa,bb);
}
function sign(payload){
  const body=Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig=crypto.createHmac("sha256",SESSION_SECRET).update(body).digest("base64url");
  return body+"."+sig;
}
function verify(token){
  if(!SESSION_SECRET || !token) return null;
  const [body,sig]=String(token).split(".");
  if(!body||!sig) return null;
  const expected=crypto.createHmac("sha256",SESSION_SECRET).update(body).digest("base64url");
  if(!safeEqual(sig,expected)) return null;
  try { const p=JSON.parse(Buffer.from(body,"base64url").toString()); return p.exp>Date.now()?p:null; } catch{return null;}
}
function auth(req,res,next){
  const token=(req.headers.authorization||"").replace(/^Bearer\s+/i,"");
  const p=verify(token);
  if(!p){return res.status(401).json({error:"Authentification administrateur requise."});}
  req.admin=p; next();
}
app.post("/api/login", async (req,res)=>{
  const password=String(req.body.password||"");
  if(!store.adminHash) store.adminHash=await bcrypt.hash(DEFAULT_ADMIN,12);
  if(!DEFAULT_ADMIN && !store.adminHash) return res.status(503).json({error:"Configurez ADMIN_PASSWORD dans .env."});
  const ok=await bcrypt.compare(password,store.adminHash);
  if(!ok) return res.status(401).json({error:"Mot de passe incorrect."});
  const token=sign({role:"admin",exp:Date.now()+8*60*60*1000});
  logEvent("admin_login");
  res.json({token,mustChangePassword:!!store.mustChangePassword});
});
app.post("/api/change-password",auth,async(req,res)=>{
  const p=String(req.body.newPassword||"");
  if(p.length<14) return res.status(400).json({error:"Choisissez au moins 14 caractères."});
  store.adminHash=await bcrypt.hash(p,12); store.mustChangePassword=false; save();
  logEvent("admin_password_changed"); res.json({ok:true});
});
app.get("/api/status",(req,res)=>res.json({app:"KivuShield Audit",version:"1.0.0",authRequired:true}));
app.get("/api/missions",auth,(req,res)=>res.json(store.missions));
app.post("/api/missions",auth,(req,res)=>{
  const {client,target,scope,expiresAt,proofReference}=req.body||{};
  if(!client||!target||!scope||!expiresAt||!proofReference)
    return res.status(400).json({error:"Client, cible, périmètre exact, expiration et preuve d'accord sont obligatoires."});
  let u; try{u=new URL(target);}catch{return res.status(400).json({error:"URL invalide."});}
  if(!["https:","http:"].includes(u.protocol) || u.username || u.password)
    return res.status(400).json({error:"URL HTTP(S) requise; identifiants dans l'URL interdits."});
  const exp=Date.parse(expiresAt);
  if(!Number.isFinite(exp)||exp<=Date.now()) return res.status(400).json({error:"La date d'expiration doit être future."});
  const s=String(scope).split(",").map(x=>x.trim().toLowerCase()).filter(Boolean);
  const host=u.hostname.toLowerCase();
  if(!s.includes(host)) return res.status(400).json({error:"Le domaine exact de la cible doit figurer dans le périmètre."});
  const mission={id:id(),client:String(client),target:u.origin,host,scope:s,expiresAt:new Date(exp).toISOString(),proofReference:String(proofReference),createdAt:new Date().toISOString(),status:"validated"};
  store.missions.push(mission); logEvent("mission_created",{missionId:mission.id,host});
  res.status(201).json(mission);
});
function isPrivate(ip){
  if(net.isIPv4(ip)){
    const a=ip.split(".").map(Number);
    return a[0]===10 || a[0]===127 || a[0]===0 || (a[0]===169&&a[1]===254) ||
      (a[0]===172&&a[1]>=16&&a[1]<=31) || (a[0]===192&&a[1]===168) || a[0]>=224;
  }
  if(net.isIPv6(ip)) return ip==="::1" || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80") || ip==="::";
  return true;
}
function requestOnce(url, timeout){
  return new Promise((resolve,reject)=>{
    const lib=url.protocol==="https:"?https:http;
    const req=lib.request(url,{method:"GET",timeout,headers:{"User-Agent":"KivuShield-Audit/1.0 (authorized defensive audit)","Accept":"text/html,*/*"}},r=>{
      r.resume(); resolve({status:r.statusCode,headers:r.headers, tls: url.protocol==="https:" ? {
        authorizedConnection:true,
        certificateExpiresAt:r.socket.getPeerCertificate()?.valid_to || null,
        protocol:r.socket.getProtocol?.() || null
      }:null});
    });
    req.on("timeout",()=>req.destroy(new Error("Délai dépassé")));
    req.on("error",reject); req.end();
  });
}
app.post("/api/audit/:missionId",auth,async(req,res)=>{
  const m=store.missions.find(x=>x.id===req.params.missionId);
  if(!m) return res.status(404).json({error:"Mission introuvable."});
  if(Date.parse(m.expiresAt)<=Date.now()) return res.status(403).json({error:"Autorisation expirée."});
  const requested=String(req.body.url||m.target);
  let u; try{u=new URL(requested);}catch{return res.status(400).json({error:"URL invalide."});}
  if(u.hostname.toLowerCase()!==m.host || !m.scope.includes(u.hostname.toLowerCase()) || !["https:","http:"].includes(u.protocol))
    return res.status(403).json({error:"Cible hors périmètre: audit bloqué côté serveur."});
  try{
    const ips=await dns.lookup(u.hostname,{all:true});
    if(!ips.length || ips.some(x=>isPrivate(x.address))) return res.status(403).json({error:"Adresse privée/réservée bloquée. Utilisez un laboratoire local séparé."});
    const timeout=Math.min(Math.max(Number(process.env.AUDIT_TIMEOUT_MS)||8000,1000),10000);
    const result=await requestOnce(u,timeout);
    const h=result.headers;
    const checks=[
      ["Strict-Transport-Security",!!h["strict-transport-security"]],
      ["Content-Security-Policy",!!h["content-security-policy"]],
      ["X-Content-Type-Options",!!h["x-content-type-options"]],
      ["Permissions-Policy",!!h["permissions-policy"]]
    ].map(([name,present])=>({name,status:present?"Informatif":"À vérifier manuellement",present}));
    if(u.protocol!=="https:") checks.push({name:"HTTPS",status:"À vérifier manuellement",present:false});
    const finding={id:id(),missionId:m.id,target:u.origin,at:new Date().toISOString(),httpStatus:result.status,tls:result.tls,checks,classification:"Contrôle HTTP non destructif; absence d'en-tête = alerte, pas preuve d'exploitation."};
    store.findings.push(finding); logEvent("audit_completed",{missionId:m.id,target:u.origin});
    res.json(finding);
  }catch(e){logEvent("audit_failed",{missionId:m.id,reason:"request_failed"});res.status(502).json({error:"Audit interrompu: cible inaccessible ou délai dépassé."});}
});
app.get("/api/findings",auth,(req,res)=>res.json(store.findings));
app.get("/api/events",auth,(req,res)=>res.json(store.events));
app.post("/api/stop",auth,(req,res)=>{logEvent("kill_switch_requested");res.json({ok:true,message:"Aucun scan asynchrone actif dans ce MVP; les requêtes sont limitées par timeout."});});
app.post("/api/ai-summary",auth,async(req,res)=>{
  const key=process.env.GEMINI_API_KEY;
  if(!key) return res.status(503).json({error:"Clé Gemini absente: configurez GEMINI_API_KEY dans .env côté serveur."});
  const data=req.body.results;
  if(!data) return res.status(400).json({error:"Résultats JSON requis."});
  const model=process.env.GEMINI_MODEL||"gemini-2.5-flash";
  try{
    const response=await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`,{
      method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({contents:[{parts:[{text:"Analyse uniquement les preuves JSON fournies. Ne crée aucune CVE, vulnérabilité, preuve ou fait absent. Distingue confirmé, à vérifier manuellement et informatif. Donne un résumé exécutif et des correctifs prudents.\nRESULTATS JSON:\n"+JSON.stringify(data).slice(0,50000)}]}]})
    });
    const json=await response.json();
    if(!response.ok) return res.status(502).json({error:"Le service Gemini a refusé la requête."});
    res.json({summary:json.candidates?.[0]?.content?.parts?.map(p=>p.text||"").join("\n")||"Aucun résumé retourné."});
  }catch{return res.status(502).json({error:"Service IA temporairement indisponible."});}
});
app.get("/api/export/:missionId",auth,(req,res)=>{
  const m=store.missions.find(x=>x.id===req.params.missionId);
  if(!m) return res.status(404).json({error:"Mission introuvable."});
  const payload={generatedAt:new Date().toISOString(),mission:m,findings:store.findings.filter(f=>f.missionId===m.id)};
  res.setHeader("Content-Disposition",`attachment; filename="kivushield-${m.id}.json"`);
  res.json(payload);
});
const port=Number(process.env.PORT)||3000;
app.listen(port,"0.0.0.0",()=>console.log(`KivuShield Audit disponible sur le port ${port}`));
