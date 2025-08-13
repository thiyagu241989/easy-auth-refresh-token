import { Injectable } from '@angular/core';
import {
  HttpEvent,
  HttpInterceptor,
  HttpHandler,
  HttpRequest,
} from '@angular/common/http';
import { Observable, throwError, BehaviorSubject } from 'rxjs';
import { catchError, finalize, switchMap, filter, take } from 'rxjs/operators';

// Models
import { HTTP_INTERCEPTOR } from '../models/core.model';

// jwt service
import { JwtService } from './jwt.service';
import { UserService } from './user.service';

@Injectable({
  providedIn: 'root',
})
export class HttpInterceptorService implements HttpInterceptor {
  private refreshingTokenSubject: BehaviorSubject<boolean> =
    new BehaviorSubject<boolean>(false);

  constructor(
    private jwtService: JwtService,
    private userService: UserService
  ) {}

  intercept(
    req: HttpRequest<any>,
    next: HttpHandler
  ): Observable<HttpEvent<any>> {
    // get token
    const token = this.jwtService.getToken();
    const refreshToken = this.jwtService.getRefreshToken();

    // Exclude appending token if the URL ends with "/auth" or "/refresh"
    if (token && !req.url.endsWith('/auth') && !req.url.endsWith('/refresh')) {
      const authReq = req.clone({
        headers: req.headers.append(
          HTTP_INTERCEPTOR.AUTH_HEADER_KEY,
          HTTP_INTERCEPTOR.AUTH_PREFIX_KEY + ' ' + token
        ),
      });

      return this.sendRequestWithToken(authReq, next);
    }

    return next.handle(req);
  }

  private sendRequestWithToken(
    req: HttpRequest<any>,
    next: HttpHandler
  ): Observable<HttpEvent<any>> {
    return next.handle(req).pipe(
      catchError((error) => {
        if (error.status === 401) {
          // Token expired, attempt to refresh
          if (!this.refreshingTokenSubject.value) {
            this.refreshingTokenSubject.next(true);

            return this.userService.refershToken().pipe(
              switchMap(() => {
                const newToken = this.jwtService.getToken();

                const newReq = req.clone({
                  setHeaders: {
                    Authorization: `${HTTP_INTERCEPTOR.AUTH_PREFIX_KEY} ${newToken}`,
                  },
                });

                return this.sendRequestWithToken(newReq, next);
              }),
              catchError(() => {
                // Refresh failed, redirect to login or handle as needed
                this.userService.logout();
                return throwError('Authentication failed');
              }),
              finalize(() => {
                this.refreshingTokenSubject.next(false);
              })
            );
          } else {
            // Wait for the token to be refreshed
            return this.refreshingTokenSubject.pipe(
              filter((refreshing) => !refreshing),
              take(1),
              switchMap(() => this.sendRequestWithToken(req, next))
            );
          }
        }

        return throwError(error);
      })
    );
  }
}
