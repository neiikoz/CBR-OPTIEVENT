// Cerbère Event : service worker minimal. Garde la page en cache pour l'ouvrir hors ligne.
// Les DONNÉES ne sont jamais mises en cache ici (elles viennent de Supabase, protégées par la connexion).
const V='cerbere-v12';
self.addEventListener('install',e=>{self.skipWaiting();});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim()));});
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET'||new URL(r.url).origin!==location.origin)return;
 e.respondWith(fetch(r).then(res=>{const c=res.clone();caches.open(V).then(x=>x.put(r,c));return res;}).catch(()=>caches.match(r).then(m=>m||caches.match(location.pathname.replace(/sw\.js$/,'')))));});
