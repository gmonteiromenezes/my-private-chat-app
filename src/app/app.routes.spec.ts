import { routes as productionRoutes } from './app.routes';
import { routes as developmentRoutes } from './app.routes.development';

describe('app routes', () => {
  it('registers the crypto debug route only in the development replacement', () => {
    expect(developmentRoutes.map((route) => route.path)).toContain('debug/crypto');
    expect(productionRoutes.map((route) => route.path)).not.toContain('debug/crypto');
  });
});
