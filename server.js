const express = require('express');
const db = require('./db');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const app = express();
app.use(express.json());
app.use(express.static('public'));
const SECRET = process.env.JWT_SECRET || 'change-this-secret';

function audit(actor, action, doc_id, detail=''){
  db.prepare(`INSERT INTO audit(actor_id, actor_email, action, doc_id, detail) VALUES(?,?,?,?,?)`).run(actor?.id||null, actor?.email||'anonymous', action, doc_id, detail);
}
function auth(req,res,next){
  const t = (req.headers.authorization||'').replace('Bearer ','');
  try{ req.user = jwt.verify(t, SECRET); next(); }
  catch{ return res.status(401).json({error:'Login required'}); }
}
function canAccess(user, doc, need='view'){
  if(!doc) return false;
  if(user.role==='admin') return true;
  if(doc.owner_id===user.id) return true;
  const s = db.prepare(`SELECT * FROM shares WHERE doc_id=? AND shared_with_id=? AND revoked=0`).get(doc.id, user.id);
  if(!s) return false;
  if(need==='download' && s.permission!=='download') return false;
  return true;
}
function isOwnerOrAdmin(user, doc){ return user.role==='admin' || doc.owner_id===user.id; }

// ===== FIX 1: SIGNUP - FORCE role='user', NEVER trust client =====
app.post('/api/signup', (req,res)=>{
  const {email,password}=req.body; // role REMOVED - user cannot send role
  if(!email || !password) return res.status(400).json({error:'Email and password required'});
  const hash = bcrypt.hashSync(password,10);
  try{
    const r = db.prepare(`INSERT INTO users(email,password,role) VALUES(?,?,?)`).run(email,hash,'user');
    const token = jwt.sign({id:r.lastInsertRowid,email,role:'user'}, SECRET, {expiresIn:'2h'});
    audit({id:r.lastInsertRowid,email}, 'signup', null, email);
    res.json({token});
  }catch{ res.status(400).json({error:'Email exists'}); }
});

app.post('/api/login', (req,res)=>{
  const {email,password}=req.body;
  const u = db.prepare(`SELECT * FROM users WHERE email=?`).get(email);
  if(!u || !bcrypt.compareSync(password,u.password)) return res.status(401).json({error:'Invalid'});
  audit(u,'login',null,'');
  res.json({token: jwt.sign({id:u.id,email:u.email,role:u.role}, SECRET, {expiresIn:'2h'}), role:u.role});
});

app.post('/api/docs', auth, (req,res)=>{
  const {title,content}=req.body;
  const r = db.prepare(`INSERT INTO documents(owner_id,title,content) VALUES(?,?,?)`).run(req.user.id,title,content||'');
  audit(req.user,'create',r.lastInsertRowid,title);
  res.json({id:r.lastInsertRowid});
});

app.get('/api/docs', auth, (req,res)=>{
  let docs;
  if(req.user.role==='admin') docs = db.prepare(`SELECT * FROM documents`).all();
  else docs = db.prepare(`SELECT * FROM documents WHERE owner_id=? UNION SELECT d.* FROM documents d JOIN shares s ON s.doc_id=d.id WHERE s.shared_with_id=? AND s.revoked=0`).all(req.user.id, req.user.id);
  audit(req.user,'list',null,'');
  res.json(docs);
});

app.get('/api/docs/:id', auth, (req,res)=>{
  const doc = db.prepare(`SELECT * FROM documents WHERE id=?`).get(req.params.id);
  if(!doc) return res.status(404).json({error:'Not found'});
  if(!canAccess(req.user, doc, 'view')){ audit(req.user,'denied_view',doc.id,''); return res.status(403).json({error:'Access denied'}); }
  audit(req.user,'view',doc.id,'');
  res.json(doc);
});

app.get('/api/docs/:id/download', auth, (req,res)=>{
  const doc = db.prepare(`SELECT * FROM documents WHERE id=?`).get(req.params.id);
  if(!doc) return res.status(404).json({error:'Not found'});
  if(!canAccess(req.user, doc, 'download')){ audit(req.user,'denied_download',doc.id,''); return res.status(403).json({error:'Download not allowed'}); }
  audit(req.user,'download',doc.id,'');
  res.setHeader('Content-Disposition', `attachment; filename="${doc.title}.txt"`);
  res.send(doc.content||'');
});

app.post('/api/docs/:id/share', auth, (req,res)=>{
  const doc = db.prepare(`SELECT * FROM documents WHERE id=?`).get(req.params.id);
  if(!doc) return res.status(404).json({error:'Not found'});
  if(!isOwnerOrAdmin(req.user, doc)){ audit(req.user,'denied_share',doc.id,''); return res.status(403).json({error:'Only owner/admin can share'}); }
  const {email, permission}=req.body;
  const target = db.prepare(`SELECT * FROM users WHERE email=?`).get(email);
  if(!target) return res.status(404).json({error:'User not found'});
  const token = Math.random().toString(36).slice(2)+Date.now().toString(36);
  const r = db.prepare(`INSERT INTO shares(doc_id,shared_with_id,permission,token,created_by) VALUES(?,?,?,?,?)`).run(doc.id,target.id,permission||'view',token,req.user.id);
  audit(req.user,'share',doc.id,`to ${email} as ${permission}`);
  res.json({share_id:r.lastInsertRowid, token, link:`/api/share/${token}`});
});

app.get('/api/share/:token', auth, (req,res)=>{
  const s = db.prepare(`SELECT * FROM shares WHERE token=? AND revoked=0`).get(req.params.token);
  if(!s){ audit(req.user,'denied_token',null,'revoked/invalid'); return res.status(403).json({error:'Link revoked or invalid'}); }
  const doc = db.prepare(`SELECT * FROM documents WHERE id=?`).get(s.doc_id);
  if(!canAccess(req.user, doc, 'view')) return res.status(403).json({error:'Access denied'});
  audit(req.user,'view_via_token',doc.id,'');
  res.json(doc);
});

// ===== FIX 2: REVOKE - OWNER CHECK + AUDIT DENIED ATTEMPTS =====
app.post('/api/shares/:id/revoke', auth, (req,res)=>{
  const s = db.prepare(`SELECT * FROM shares WHERE id=?`).get(req.params.id);
  if(!s) return res.status(404).json({error:'Not found'});
  const doc = db.prepare(`SELECT * FROM documents WHERE id=?`).get(s.doc_id);
  if(!doc) return res.status(404).json({error:'Doc not found'});
  if(!isOwnerOrAdmin(req.user, doc)){
    audit(req.user,'denied_revoke',doc.id,`tried to revoke share ${s.id}`);
    return res.status(403).json({error:'Only owner/admin can revoke'});
  }
  db.prepare(`UPDATE shares SET revoked=1 WHERE id=?`).run(s.id);
  audit(req.user,'revoke',doc.id,`share ${s.id}`);
  res.json({ok:true});
});

app.delete('/api/docs/:id', auth, (req,res)=>{
  const doc = db.prepare(`SELECT * FROM documents WHERE id=?`).get(req.params.id);
  if(!doc) return res.status(404).json({error:'Not found'});
  if(!isOwnerOrAdmin(req.user, doc)){ audit(req.user,'denied_delete',doc.id,''); return res.status(403).json({error:'Only owner/admin can delete'}); }
  db.prepare(`DELETE FROM documents WHERE id=?`).run(doc.id);
  db.prepare(`UPDATE shares SET revoked=1 WHERE doc_id=?`).run(doc.id);
  audit(req.user,'delete',doc.id,'');
  res.json({ok:true});
});

app.get('/api/docs/:id/audit', auth, (req,res)=>{
  const doc = db.prepare(`SELECT * FROM documents WHERE id=?`).get(req.params.id);
  if(!doc) return res.status(404).json({error:'Not found'});
  if(!isOwnerOrAdmin(req.user, doc)) return res.status(403).json({error:'Only owner/admin can see trail'});
  res.json(db.prepare(`SELECT * FROM audit WHERE doc_id=? ORDER BY id`).all(doc.id));
});

// ===== FIXED FOR RENDER: Use Render's PORT =====
const PORT = process.env.PORT || 3000;
app.listen(PORT, ()=>console.log('Running on ' + PORT));