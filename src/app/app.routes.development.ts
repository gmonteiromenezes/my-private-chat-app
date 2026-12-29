import { Routes } from '@angular/router';

/** Development-only routes, swapped in via fileReplacements. */
export const routes: Routes = [
  {
    path: 'home',
    loadComponent: () => import('./home/home.page').then((m) => m.HomePage),
  },
  {
    path: 'debug/crypto',
    loadComponent: () => import('./debug/crypto-debug.page').then((m) => m.CryptoDebugPage),
  },
  {
    path: '',
    redirectTo: 'home',
    pathMatch: 'full',
  },
];
