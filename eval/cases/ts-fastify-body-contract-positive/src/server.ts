import fastify from 'fastify';
import { create } from './service.js';

const app = fastify();
app.addHook('onRequest', async (request) => {
  await request.jwtVerify();
});
app.post('/items', async (request) => create(request.body));
