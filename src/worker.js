const json=(data,status=200)=>new Response(JSON.stringify(data),{
 status,headers:{'content-type':'application/json','cache-control':'no-store'}
});
async function body(req){try{return await req.json()}catch{return{}}}
async function currentUser(req,env){
 const username=req.headers.get('x-user')||'';
 if(!username)return null;
 return await env.DB.prepare(
  'SELECT id,username,full_name,department,role,active FROM users WHERE username=? AND active=1'
 ).bind(username).first();
}
async function audit(env,reqId,user,action,details=''){
 await env.DB.prepare(
  'INSERT INTO audit_trail(requisition_id,username,department,action,details) VALUES(?,?,?,?,?)'
 ).bind(reqId||null,user?.username||'',user?.department||'',action,details).run();
}
export default{
 async fetch(req,env){
  const url=new URL(req.url);
  if(!url.pathname.startsWith('/api/'))return env.ASSETS.fetch(req);

  if(url.pathname==='/api/login'&&req.method==='POST'){
   const b=await body(req);
   const user=await env.DB.prepare(
    'SELECT id,username,full_name,department,role FROM users WHERE username=? AND password=? AND active=1'
   ).bind((b.username||'').trim().toLowerCase(),b.password||'').first();
   if(!user)return json({error:'Wrong username or password'},401);
   await audit(env,null,user,'Logged in');
   return json({user});
  }

  const user=await currentUser(req,env);
  if(!user)return json({error:'Please login again'},401);

  if(url.pathname==='/api/state'&&req.method==='GET'){
   const requisitions=(await env.DB.prepare(
    'SELECT * FROM requisitions ORDER BY id DESC LIMIT 500'
   ).all()).results;
   const auditTrail=(await env.DB.prepare(
    'SELECT * FROM audit_trail ORDER BY id DESC LIMIT 300'
   ).all()).results;
   const users=(await env.DB.prepare(
    'SELECT id,username,full_name,department,role,active FROM users ORDER BY department,username'
   ).all()).results;
   return json({user,requisitions,audit:auditTrail,users});
  }

  if(url.pathname==='/api/requisitions'&&req.method==='POST'){
   const b=await body(req);
   if(!b.item||!String(b.item).trim())return json({error:'Enter item'},400);
   const reqNo='REQ-'+new Date().toISOString().slice(0,10).replaceAll('-','')+'-'+Date.now().toString().slice(-6);
   const result=await env.DB.prepare(
    `INSERT INTO requisitions(req_no,department,requested_by,item,qty,unit,reason,priority,status)
     VALUES(?,?,?,?,?,?,?,?, 'Pending')`
   ).bind(reqNo,user.department,user.username,String(b.item).trim(),
    Number(b.qty)||1,b.unit||'',b.reason||'',b.priority||'Normal').run();
   const id=result.meta.last_row_id;
   await audit(env,id,user,'Created requisition',reqNo+' '+b.item);
   return json({ok:true,id,req_no:reqNo});
  }

  const statusMatch=url.pathname.match(/^\/api\/requisitions\/(\d+)\/status$/);
  if(statusMatch&&req.method==='POST'){
   const b=await body(req),id=Number(statusMatch[1]);
   const old=await env.DB.prepare('SELECT * FROM requisitions WHERE id=?').bind(id).first();
   if(!old)return json({error:'Requisition not found'},404);
   if(Number(b.version)!==old.version)
    return json({error:'Another user updated this requisition. Refreshing now.'},409);
   await env.DB.prepare(
    `UPDATE requisitions SET status=?,updated_at=CURRENT_TIMESTAMP,version=version+1
     WHERE id=? AND version=?`
   ).bind(b.status,id,old.version).run();
   await audit(env,id,user,'Changed status',old.status+' to '+b.status);
   return json({ok:true});
  }

  if(url.pathname==='/api/users'&&req.method==='POST'){
   if(user.role!=='Admin')return json({error:'Administration only'},403);
   const b=await body(req);
   if(!b.username||!b.password||!b.department)return json({error:'Complete user details'},400);
   try{
    await env.DB.prepare(
     'INSERT INTO users(username,password,full_name,department,role,active) VALUES(?,?,?,?,?,1)'
    ).bind(b.username.trim().toLowerCase(),b.password,b.full_name||'',b.department,b.role||'User').run();
   }catch(e){return json({error:'Username already exists'},409)}
   await audit(env,null,user,'Created user',b.username+' '+b.department);
   return json({ok:true});
  }

  const userMatch=url.pathname.match(/^\/api\/users\/(\d+)\/toggle$/);
  if(userMatch&&req.method==='POST'){
   if(user.role!=='Admin')return json({error:'Administration only'},403);
   await env.DB.prepare('UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?')
    .bind(Number(userMatch[1])).run();
   await audit(env,null,user,'Activated/deactivated user','User ID '+userMatch[1]);
   return json({ok:true});
  }

  return json({error:'API route not found'},404);
 }
};
