import { MpcOlmWeb } from './mpc-olm.web';

describe('MpcOlmWeb', () => {
  it('fails closed without performing crypto', async () => {
    const plugin = new MpcOlmWeb();
    await expectAsync(plugin.runLocalRoundtrip()).toBeRejected();
  });
});
