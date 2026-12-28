const json=(data,status=200)=>new Response(JSON.stringify(data),{
 status,headers:{'content-type':'application/json'}
});
const now=()=>new Date().toISOString().replace('T',' ').slice(0,19);

async function getUser(req,env){
 const username=req.headers.get('x-user');
 if(!username)return null;
 return await env.DB.prepare(
  'SELECT id,username,full_name,department,role,active FROM users WHERE username=? AND active=1'
 ).bind(username).first();
}
async function audit(env,user,action,details){
 await env.DB.prepare(
  'INSERT INTO audit_trail(username,department,action,details,created_at) VALUES(?,?,?,?,?)'
 ).bind(user.username,user.department,action,details,now()).run();
}

const FLOW={
 'Accounts - Funds Check':{
  role:'Accounts',label:'Funds Available - Send to HSA',
  next:'HSA - Recommendation'},
 'HSA - Recommendation':{
  role:'HSA',label:'Recommend',
  nextNormal:'Stores - Take to Medical Superintendent',
  nextEmergency:'Stores - Submit to Procurement'},
 'Stores - Take to Medical Superintendent':{
  role:'Stores',label:'Taken to Medical Superintendent',
  next:'Medical Superintendent - Approval'},
 'Medical Superintendent - Approval':{
  role:'Medical Superintendent',label:'Approve',
  next:'Procurement - RFQs and Purchase Order'},
 'Medical Superintendent - Certification':{
  role:'Medical Superintendent',label:'Certify Emergency',
  next:'Accounts - Funds Check'},
 'Stores - Submit to Procurement':{
  role:'Stores',label:'Submit to Procurement',
  next:'Procurement - Direct Purchase'},
 'Procurement - RFQs and Purchase Order':{
  role:'Procurement',label:'RFQs Done, PO Sent - Notify Accounts',
  next:'Accounts - Payment'},
 'Procurement - Direct Purchase':{
  role:'Procurement',label:'Direct Purchase PO Sent - Notify Accounts',
  next:'Accounts - Payment'},
 'Accounts - Payment':{
  role:'Accounts',label:'Paid - POP Sent to Procurement',
  next:'Procurement - Collect Goods'},
 'Procurement - Collect Goods':{
  role:'Procurement',label:'Goods Collected - Delivered to Stores',
  next:'Stores - GRN'},
 'Stores - GRN':{
  role:'Stores',label:'GRN Raised - Complete',
  next:'Completed'}
};

export default{
 async fetch(req,env){
  const url=new URL(req.url);
  try{
   if(url.pathname==='/api/login'&&req.method==='POST'){
    const b=await req.json();
    const user=await env.DB.prepare(
     `SELECT id,username,full_name,department,role FROM users
      WHERE username=? AND password=? AND active=1`
    ).bind(b.username,b.password).first();
    if(!user)return json({error:'Invalid username or password'},401);
    await audit(env,user,'LOGIN','Logged in');
    return json({user});
   }

   if(url.pathname.startsWith('/api/')){
    const me=await getUser(req,env);
    if(!me)return json({error:'Please login again'},401);

    if(url.pathname==='/api/state'){
     const requisitions=(await env.DB.prepare(
      'SELECT * FROM requisitions ORDER BY id DESC').all()).results;
     const auditRows=(await env.DB.prepare(
      'SELECT * FROM audit_trail ORDER BY id DESC LIMIT 300').all()).results;
     const users=(await env.DB.prepare(
      `SELECT id,username,full_name,department,role,active
       FROM users ORDER BY department,username`).all()).results;
     return json({requisitions,audit:auditRows,users,flow:FLOW});
    }

    if(url.pathname==='/api/requisitions'&&req.method==='POST'){
     if(me.role!=='Stores')
      return json({error:'Only Stores Officer prepares Purchase Requisition'},403);
     const b=await req.json();
     if(!b.item||!b.requesting_department||!b.stores_officer)
      return json({error:'Complete item, requesting department and stores officer'},400);
     const type=b.req_type==='EMERGENCY'?'EMERGENCY':'NORMAL';
     const stage=type==='EMERGENCY'
      ?'Medical Superintendent - Certification'
      :'Accounts - Funds Check';
     const info=await env.DB.prepare(
      `INSERT INTO requisitions
       (req_no,department,requested_by,item,qty,unit,reason,priority,status,
        req_type,requesting_department,stores_officer,stage,created_at,updated_at)
       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
     ).bind('PENDING',b.requesting_department,me.username,b.item,
      Number(b.qty||1),b.unit||'',b.reason||'',type,'Pending',
      type,b.requesting_department,b.stores_officer,stage,now(),now()).run();
     const id=info.meta.last_row_id;
     const reqNo='REQ-'+String(id).padStart(5,'0');
     await env.DB.prepare('UPDATE requisitions SET req_no=? WHERE id=?')
      .bind(reqNo,id).run();
     await audit(env,me,'CREATE '+type+' REQUISITION',
      reqNo+' | '+b.item+' | Requesting: '+b.requesting_department+
      ' | Stores Officer: '+b.stores_officer+' | Stage: '+stage);
     return json({ok:true,id,req_no:reqNo});
    }

    let m=url.pathname.match(/^\/api\/requisitions\/(\d+)\/advance$/);
    if(m&&req.method==='POST'){
     const b=await req.json();
     const r=await env.DB.prepare('SELECT * FROM requisitions WHERE id=?')
      .bind(m[1]).first();
     if(!r)return json({error:'Requisition not found'},404);
     if(r.version!==b.version)
      return json({error:'Updated by another user. Refreshing...'},409);
     const step=FLOW[r.stage];
     if(!step)return json({error:'No next step for '+r.stage},400);
     if(me.role!==step.role)
      return json({error:'This stage belongs to '+step.role},403);

     let nextStage,status='Pending';
     if(b.action==='refute'){
      if(!['Accounts','HSA','Medical Superintendent'].includes(me.role))
       return json({error:'You cannot refute this requisition'},403);
      nextStage='Refuted';status='Refuted';
     }else{
      nextStage=r.req_type==='EMERGENCY'
       ?(step.nextEmergency||step.next)
       :(step.nextNormal||step.next);
      if(nextStage==='Completed')status='Completed';
      else if(r.stage.includes('Medical Superintendent'))status='Approved';
      else status=r.status==='Approved'?'Approved':'Pending';
     }
     const info=await env.DB.prepare(
      `UPDATE requisitions SET stage=?,status=?,version=version+1,updated_at=?
       WHERE id=? AND version=?`
     ).bind(nextStage,status,now(),r.id,r.version).run();
     if(!info.meta.changes)
      return json({error:'Updated by another user. Refreshing...'},409);
     await audit(env,me,
      b.action==='refute'?'REFUTED':'ADVANCED',
      r.req_no+' | '+r.item+' | '+r.stage+' -> '+nextStage);
     return json({ok:true,stage:nextStage});
    }

    if(url.pathname==='/api/users'&&req.method==='POST'){
     if(!['ICT','Stores'].includes(me.role))
      return json({error:'Only ICT or Stores can create users'},403);
     const b=await req.json();
     await env.DB.prepare(
      `INSERT INTO users(username,password,full_name,department,role)
       VALUES(?,?,?,?,?)`
     ).bind(b.username,b.password,b.full_name,b.department,b.role).run();
     await audit(env,me,'CREATE USER',b.username+' | '+b.department+' | '+b.role);
     return json({ok:true});
    }

    m=url.pathname.match(/^\/api\/users\/(\d+)\/toggle$/);
    if(m&&req.method==='POST'){
     if(!['ICT','Stores'].includes(me.role))
      return json({error:'Only ICT or Stores can manage users'},403);
     await env.DB.prepare(
      'UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?'
     ).bind(m[1]).run();
     await audit(env,me,'TOGGLE USER','User ID '+m[1]);
     return json({ok:true});
    }
    return json({error:'Not found'},404);
   }
   return env.ASSETS.fetch(req);
  }catch(e){
   return json({error:e.message},500);
  }
 }
};
