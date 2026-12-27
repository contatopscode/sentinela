import fastify from 'fastify';
import { compute } from './service.js';

const app = fastify();
app.addHook('onRequest', async (request) => {
  await request.jwtVerify();
});
app.get('/compute', async (request) => compute(request.query.formula));
