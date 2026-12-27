import fastify from 'fastify';
import { page } from './service.js';

const app = fastify();
app.addHook('onRequest', async (request) => {
  await request.jwtVerify();
});
app.get('/hello', async (request, reply) =>
  reply.type('text/html').send(page(request.query.name)),
);
