import http from 'node:http';
import axios from 'axios';
const server = http.createServer((req, res) => { res.end(JSON.stringify({ ok: true, path: req.url })); });
server.listen(4321, '127.0.0.1', async () => {
  try {
    const r = await axios.get('http://127.0.0.1:4321/health', { timeout: 3000 });
    console.log('response', r.status, r.data);
  } catch (e) {
    console.error('request failed:', e.code, e.message);
    process.exitCode = 1;
  } finally { server.close(); }
});
