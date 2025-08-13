@Injectable({ providedIn: 'root' })
export class AuthService {
  private refreshing = false;
  private refreshSubject = new Subject<any>();

  constructor(private http: HttpClient) {}

  getAccessToken(): string {
    return localStorage.getItem('access_token') || '';
  }

  isTokenExpired(): boolean {
    const token = this.getAccessToken();
    if (!token) return true;

    const payload = JSON.parse(atob(token.split('.')[1]));
    return payload.exp * 1000 < Date.now(); // expired
  }

  refreshToken(): Observable<any> {
    return this.http.post('/api/refresh-token', {
      refreshToken: localStorage.getItem('refresh_token')
    }).pipe(tap((res: any) => {
      localStorage.setItem('access_token', res.accessToken);
      localStorage.setItem('refresh_token', res.refreshToken);
    }));
  }
}
