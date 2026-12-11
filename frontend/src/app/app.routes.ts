import { Routes } from '@angular/router';
import { authGuard } from './auth/auth.guard';
import { Dashboard } from './dashboard/dashboard';
import { Certificates } from './certificates/certificates';
import { SignaturePage } from './signature/signature';
import { Lab } from './lab/lab';
import { Profile } from './profile/profile';

export const routes: Routes = [
  { path: '', component: Dashboard, canActivate: [authGuard], title: 'QuantaPKI' },
  { path: 'certificates', component: Certificates, canActivate: [authGuard], title: 'Certificats · QuantaPKI' },
  { path: 'signature', component: SignaturePage, canActivate: [authGuard], title: 'Signature · QuantaPKI' },
  { path: 'lab', component: Lab, canActivate: [authGuard], title: 'Labo PQC · QuantaPKI' },
  { path: 'profile', component: Profile, canActivate: [authGuard], title: 'Profil · QuantaPKI' },
  { path: '**', redirectTo: '' },
];
