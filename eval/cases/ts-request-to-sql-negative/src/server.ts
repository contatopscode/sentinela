import fastify from 'fastify';
import { list } from './service.js';

const app = fastify();
app.addHook('onRequest', async (request) => {
  await request.jwtVerify();
});
app.get('/items', async (request) => list(request.query.sort));
