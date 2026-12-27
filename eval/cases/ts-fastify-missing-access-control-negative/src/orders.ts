import type { FastifyInstance } from 'fastify';

export default async function orders(app: FastifyInstance) {
  app.delete('/orders/:id', async (request) => remove(request.params.id, request.user.id));
}
