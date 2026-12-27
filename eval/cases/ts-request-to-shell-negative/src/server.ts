import fastify from 'fastify';
import { convert } from './service.js';

const app = fastify();
app.addHook('onRequest', async (request) => {
  await request.jwtVerify();
});
app.get('/convert', async (request) => convert(request.query.name));
