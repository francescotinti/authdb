{ Reading JWTs (authdb.jwt) and the OpenID Connect client (authdb.oidc), with a provider that
  never leaves the program: its answers are fixed texts, and the ID tokens were signed once by
  openssl, with a clock stopped at VectorsNow. The names inside the tokens are Italian
  (fornitore.example the provider, sito-di-prova the client id, chiave-1 the key) because the
  tokens were made for the tests of Pascal Server Pages, whose tools/fornitore_finto.py --vettori
  writes them; the whole flow against a provider on the network is tested there. }
unit authdb.oidc.tests;

interface

uses
  blaise.testing, SysUtils, StrUtils, Generics.Collections, Encoding.Base64, authdb.jwt, authdb.oidc;

type
  TTestProvider = class(TOidcClient)
  public
    Moment: Int64;
    { the requests made, one per line: method, address, body, authorization }
    Requests: TList<String>;
    Document, Keys, TokenAnswer: string;
    TokenStatus: Int;
    Silent: Boolean;
    function HowMany(const Piece: string): Int;
  protected
    function ClockSeconds: Int64; override;
    function Fetch(const Method, Address, Body, Authorization: string; out Status: Int; out Answer: string): Boolean; override;
  end;

  TOidcTests = class(TTestCase)
  private
    function Provider: TTestProvider;
    function Refusal(Client: TOidcClient; const Token: string): string;
  published
    procedure Base64ForAddresses;
    procedure ReadingAToken;
    procedure CheckingAnIdentityToken;
    procedure KeysThatChange;
    procedure TheWholeExchange;
    procedure AProviderThatAnswersBadly;
  end;

implementation

const
  { keys made and thrown away on the spot, signatures by openssl }
  VectorsNow = 1800000000;
  KeyOneN = 'mLJbh3fHHCjE52BiFmINOJWzERjmF-lFUFxiFYOpcSNQtfmWL_JhZuPuPqh22imEs5cHEEyULvXUbuesOTjLXQ9aR0yVeUOi4_-1'
    + 'PcryDwLNMATaj3zIdUEAryEUEO5VYq3gUO3Y3ZId7vvIXbP0JBsqA7BAFhFm-vXaVDuZ9nhHmJ2PTcBLcOP9651CZSpvkEjDjLe2'
    + 'RKAI_IzsbhMFzAhtHajK7vGqEDrDGsy8nNtTCF2d04ZXCSLJYVTPF_H5_V5qzW8o8tqRK6XUbc3WzleIwfwVDmKczzS_er0HsS1i'
    + 'OwTJ83nUbodVPyeVActD87W2sUx204c6TrFBi_F26w';
  KeyTwoN = 'sPelIjotI-qgaRomUtQXfFIf-Uou_Peq7WfOqcAs9YLm7bL96alTC6mB7lPCikqC9evOlSNVV5ZYOT40O3R9Kk3CNAAMYMAEhwu0'
    + '3pEwGQyQHlUECVW81WuILUCLq5-o00XLVig7eqP57FzT1LuYIdI-8uBJUDSXNQNrT8LdVPr2pTUoUFu5YSaVW8Jz2LAILdKRmTwR'
    + '_PgSYd0TJ-Mv7VB74Z-74HpZzi_jMGwXNF6NbZr__3MdL72uLf_ZJfcxJOtxGLaZAZG1nDShWLnWvBKddipkg3GJLGLbhOGHUls6'
    + '-UjTlhMpHyhy6wqbRdHorfaGj6vH7B3BcvRVbOAczQ';
  TokenGood = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5'
    + 'OTk5OTAwLCJleHAiOjE4MDAwMDM2MDB9.g-rheLUHjTAEg_6cuxfLfr-GLzQ2SPvRe7oeDbWUUwsc-q6aMrSk8smsTFAEdeU5kxI'
    + 'xNHpLQa7-4hWkQz0lRY7EuNDxWX0LRVPvAlXkPan170cRFEJSq0OlGsdC_IH8IP7Ra71Vd1-oAvflgeY9pSZoYAL-1MQVxD1kOaU'
    + 'nqfW8htXGH6DatuigOrcB2rspPvqAIDaFh2gPZJzY0WR0ELBh-Cv2UKuL88cT1lHKE3675UAYSJb3IMpNFqkG01M5wIOLb1sHP5y'
    + 'R2shkgp1WSx91elJeDQlUnsD9zbskaHzpbMBwvuQNp06LBMO26OVUILSDQ_8pCWGCGHl7PXr08w';
  TokenTwoAudiences = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjpbImFsdHJvLXNpdG8iLCJzaXRvLWRpLXByb3ZhIl0sInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4'
    + 'YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXBy'
    + 'b3ZhIiwiaWF0IjoxNzk5OTk5OTAwLCJleHAiOjE4MDAwMDM2MDAsImF6cCI6InNpdG8tZGktcHJvdmEifQ.eB1ipUXAKUI7w4M1O'
    + 'R24IDykRksRjM6G0zwX46qsCCNc_4_UpKS5QtPUJzMZMkP5r-Yz7_M_epfYGp-80YcCEJt-S5kHcXZAEk1uhtDFRFnzz0QMsbPta'
    + 'd859r4hssM0pJrYLwUmBPezjLFiKvcTB3mFiFRYaeTk7yJLRfo8C2DBWIx2yo8sZNVNLJdl74ab1h3ASYFbynPD5QNdmsdK7yb7f'
    + 'Gqtq_iCXq2iB6Wx64Z8C_3UC20lcy1mmkrrXoVsvJNp9DmtUoz9nAoC1KsZb78BhBwIoPqa1fvJ4GSR9HQs98c57FMz1hOuBUTnH'
    + 'bhV6qE-Sg4eMNbBdo82iJM65g';
  TokenTwoAudiencesNoAzp = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjpbImFsdHJvLXNpdG8iLCJzaXRvLWRpLXByb3ZhIl0sInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4'
    + 'YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXBy'
    + 'b3ZhIiwiaWF0IjoxNzk5OTk5OTAwLCJleHAiOjE4MDAwMDM2MDB9.UeONKPTyz-FFz3m5sJuBFbaKeqI-WvBPb4MObj1ZFJ6ncJF'
    + 'WKwMoKNmsKxn98lJ9eGJXOX-SYezhqqkK4O2MrGgfsMS1jXHdJOE70XPZ6n3wFekk4UW6-6gQjAuDvpKcP6VXBuoIhhAKra4RuBo'
    + 'PEkQ6nF59w6-0SC6QsZInzl00lJYHRuxqpVtmBHys25x8YtRvy47_pQbOsWZb6Sepe9bHzai6ALv8yovG-lmXAtt0JxjmsIdUMZM'
    + 'iTP5mg3gVO5AqpWXwC3gA1wmw5c7IkvratmsbX8BvPswHoFB3c9eEBy0n8y4s05d20IJJT3zEIpvHW9Pf57Wjk0SJqlbuIA';
  TokenAzpOfAnother = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5'
    + 'OTk5OTAwLCJleHAiOjE4MDAwMDM2MDAsImF6cCI6ImFsdHJvLXNpdG8ifQ.GuX9RJ5YK096vzsPUkMNqbgFcg18_wHd4gsg_Bfyx'
    + 'JIFEQcRa6y9k8ICug3h0CT9NTOkduH5HuT6op0BOpQNweT_ePj-tR9efoKBE0ysLlQC1CVeMZtv_w7uv8Zv4yWKfYDfLLMdfSZHN'
    + 'vCcEX3jdOqKQUIW0u7e1aa4hUV80hzkwr3yfGuk9_Z8GfHf7n12RIZr8MuQPYYoXZmbzUVTenWrw_r0NA24JHknFfXLtZgCu7lt2'
    + '7ql1RrYbfWKtMLPn_W3UXpAdrBgeVu21EyVPMnYGV-j4Snk35icveDkorRxZG70LA6H49WNP7c7f6bmqMvBA7e4ZcLSgxhhMWa06'
    + 'g';
  TokenOtherAudience = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoiYWx0cm8tc2l0byIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1haWxf'
    + 'dmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5OTk5'
    + 'OTAwLCJleHAiOjE4MDAwMDM2MDB9.R5J23FT1nQRuakDUhpO7aqEETXydujlbx4Z83uINgLRPHthMR84R2aYqEZge1pjY2vqOQbc'
    + 'HSMLK-St6Us9T4TtagXI2nc5Zl1Kms5Crtd1QZF6IRy7LK-9tSU61CAWTLrp1SBxRtHCqOtbdqFaGdHGbBDeXrTgE4uSlaE2SnhB'
    + 'j6UVT4daq96yq5R3D9oyQT01_XyoSstSXEqrpqrY1U4uwokgRe4gtUBAPcSNBkvA9YveWJxZ1FYDZZy6Ux1nODEA25syNE2Z3HPo'
    + 'JnsFo4TwRWqWQDDfG-MJ8zQiTFLvZB4nv_RQf4XA-7lZ0ISB1iKYtgrTQRcl69jzImoAMFw';
  TokenOtherIssuer = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2FsdHJvLmV4YW1wbGUi'
    + 'LCJhdWQiOiJzaXRvLWRpLXByb3ZhIiwic3ViIjoidXRlbnRlLTQyIiwiZW1haWwiOiJhZGFAZXhhbXBsZS5jb20iLCJlbWFpbF92'
    + 'ZXJpZmllZCI6dHJ1ZSwibmFtZSI6IkFkYSBMb3ZlbGFjZSIsIm5vbmNlIjoibm9uY2UtZGktcHJvdmEiLCJpYXQiOjE3OTk5OTk5'
    + 'MDAsImV4cCI6MTgwMDAwMzYwMH0.fhjjD4BIb_sM3KUD7WTqPu1Mt9ApjFFVXJrlzQnzV0CW7AkcxCcA4IzTJVxRKzoEqkrn8Yrl'
    + 'ZJmTE0qSzIf9zR4MS5DPz7Nm3pMqxYpiUGZwJA8hok4sqX0Ytp-kI8Fok4lPBK-yHv5_W_XrpBZYDAsDH3Q_3NHSCWZDa1je122L'
    + 'njc_XOFCSYEcbOXitUQjDCZ_qAN8kYFhPTWfvN9w6uuVsBBj7DIgYNLAueBNM90meYqbd_q3oba2MGuNehP7icXCq1l1jBt47NVe'
    + 'K08aCcpuSn9hQR7ROVBDLmlqXtRLvCKMT_AHbLNVOmhQ5kMqwu-T3x25eQQVv14F0KuMzw';
  TokenExpired = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5'
    + 'OTk5OTAwLCJleHAiOjE3OTk5OTkwMDB9.PEKuyomMt8zSlYPWTsIVc0yGwdiAnSRW3lvqhncrOuLSNhl7ZOhNETsqWjA3Q9wRZYm'
    + 'uPc6ZW1bMKQRqH5VOigLYGhO-vPxFUCgksXOpG-zvZ9602vyB9h87DGVFw2YgSO71yXejbEjBlarOUiyAAjoMGJcicWcGPgXgNVr'
    + 'TYozaxbmjzpgEIa85p3SZGvuSbbNawTDtH09hrM0juOm7_6BlGFc-hnGS2ZCgCZby0NdUaFdT2YdJ3uA7qTK2_9ZD69kHofnkULz'
    + 'MBLscNne9JfOZUUtZ9nQINF2MwOEqZzcKJ41Mcy_aCto7Y96VLgQ_mIx6OvXSgBmCuhurd-qj8Q';
  TokenNoExpiry = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5'
    + 'OTk5OTAwfQ.hud4Gok9139vi_bpEteBcXyKsn9cDM-e-Dmd8EZGkeTxCTHDGR4OkjZifVAKsaGX0WFqiw9BPymZLCcU6KA-y1grc'
    + 'hMySE6IcjjLBRo6FcVB54n_rtA6RhlkKomKXpN3EKtPU759YimOI4esgJy6hqdfjqpY43V6LgEtgqIdIRbMKxw5RHv68Mwe2M_lP'
    + 'YH3M-507t7rPfPdzpNPDJgPOqX4rAKdB3U0MC0y_lkMpBhtLlKs2NPb7BNbFaHQkcNjYcvyxcUMk9ui-TyvHsXUS2LmPjEfzVmni'
    + 'pVgwlk6HESroqBUYCSfKO1s2J0jVcFFhNN2OtUKm7jBRhFgNdQrwQ';
  TokenFutureDate = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxODAw'
    + 'MDAxMDAwLCJleHAiOjE4MDAwMDM2MDB9.VZXNyaJqDBA-IY_usi_pDL6foGNh0Muu-wpgrSi3hrT4p78ZJ4GPlMTU7TOYBC5Wg9d'
    + 'Sj730CrqBv3ju2UmBOq3OBBPysd-Z9xkBVrlAs1niaVtvo9xB4bp1fX38SMdmcI0RYqz_pRGBmOUlJDCvJRVI7URMhvpXgt5UkRk'
    + 'twe626qu808bTxzT7Vy0_-6C-ZlYYTo2ixJ_FrOKq65YuTFkDTSddX7G997lGS0WZ-Lj0eKlMJtSRl_MXipKQAGbbeGtSkNL_c-t'
    + '4PkteJRR8CwbvkBOtXcOhlVGidbtJbTpq9RYrvBQxOvl9Y4fy5hWHAUOPMZuQ2c-yvc7wb42LPw';
  TokenNotYetValid = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5'
    + 'OTk5OTAwLCJleHAiOjE4MDAwMDM2MDAsIm5iZiI6MTgwMDAwMTAwMH0.VjzX9U5eUy9vxLarGb1FQ2ix0HLTlTd26-g9MstSRn3C'
    + '2RlCrql6Egdgh6PdfeE0ITVwuDG5SsLXeHdtJj-DYHgZdJR9AfGaSQDffQdrBwe553UimN6jWrdssOKmEJC11y2wRqjL1xX8loT1'
    + '6YmIX8uSHBmjxDztcp9tCBj0yJzp0aBxgOSEfvYbRtptxa7ekJCYie8TDoYYcYsXS91CAhmoDgdfzckQzCXeMC9QagozUzejD0qy'
    + '2EK_95y_u57OJPPlUPak5BN9JN-rPh7XaryV6MTSk3ijERmeLsntRVOKok9x25G9kRKD_Syp8CwHLHXKFnkY9--6A8zlOTMduA';
  TokenOtherNonce = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6InVuLWFsdHJvIiwiaWF0IjoxNzk5OTk5OTAw'
    + 'LCJleHAiOjE4MDAwMDM2MDB9.iLe-Ap47tk0rmYJNNQK2RljAoLvLOy08PMD8PH-U9SIbXEugrJDqV1qZVCb3J4yQy3rhjfNtwWZ'
    + '7nwUmn9jlZ58quP9uSJyAK55yXOszYEqPPMk24-5sRiPeFHiDJHiMxY12Z3obIpMza91R3PUgEM46pPto-070X-tjP5XfCbKtKfI'
    + 'LeAfEXUjI5RX83vhSC7m7S5jfyVBiGi3rjodQvysWrXcK4VLFL-4JmU0aQ2YFxjuB2g8bi8Jcoj20BKj0BLbu5qMA746ns-v-Xv5'
    + 'kDDkxhwHmtKzcGgweeX0TN-wg3kNkBQYd-5K4lYdzPggaV5n0hl-aH7rx4cFfv3oN5Q';
  TokenNoSubject = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQiOnRydWUs'
    + 'Im5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5OTk5OTAwLCJleHAiOjE4MDAw'
    + 'MDM2MDB9.IMnKx4qpCXAV_dzqSW5Y0dfSOtG8oOmB-E5LlxjWBc59Zy0LLDB94IU2k-xkwDIcxtzCDln4P4dtizddLdYtWfIGexm'
    + 'FBSQpBL1_gepksDXCBeCk85xfEjTKXUiMYuCcVnBa94N1FstkVp6_8dR1AY7DuYxWX-0JTbqBXHV7oXCBqU2RjOlmONl1UYkOWL3'
    + 'grWlyeaE8yIe8u2sxmSwpVjGp0J4KbKHrCG9H3FMcOuL3dyyzVOldGrRj0Wc5JRbKZ2hH8uRY9d4LGGBCeIR1inULUMRQVH7vGBo'
    + 'FQe0tOlD7EM2H6g-1soHAEY90mAjli1Dvbyhid4j51EBikZ2alw';
  TokenNotVerified = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOmZhbHNlLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5OTk5OTAwLCJleHAiOjE4MDAwMDM2'
    + 'MDB9.gBpuomQr-wJp-dJDvlCnyebLewNKV42n5Gd2cIvX5_3moDAvrH4BzbN8YuNfLw8erNfTdLpKMcM_j9cbwbzS7VWX9-cHsFC'
    + 'H8DN0FX-sS7LgdL6lpDZ-fEHZNUub3HglpVf8LI7kMAqUQULnw-IT2EBKgu-jWzy-EG34qDm6wT6jpEU9ejQl5QdpHv2MfqeoDKG'
    + 'dSpiGUCV7wnBjtzui-Hf4kSCJ12bc7HrL42d3eJcqb1i1u2pbQNXGZghdN8OBCTLSncwE-P0PuqXRan26BQsnIk_Vo_-_o1ECsA4'
    + 'QLLvnYnEGgn-N8lzvWIvfLS80ns8FT3eOkBOa7EnO7nP4tQ';
  TokenVerifiedAsText = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOiJ0cnVlIiwibmFtZSI6IkFkYSBMb3ZlbGFjZSIsIm5vbmNlIjoibm9uY2UtZGktcHJvdmEiLCJpYXQiOjE3'
    + 'OTk5OTk5MDAsImV4cCI6MTgwMDAwMzYwMH0.Yc5LFDK_pShef1ctDlOXZIJql9-rtz0QGHA5Wj2n9hKP6qKBTFBzlpOxRCuaG5iF'
    + 'JsADhH1-sAHcHYK_C3mmnUR8HNMstT_beQHEXFRI5DcX00kN0WniD4Dlc8-4RJs2O_MoPwgrsKdluze8kbWJnUySj01FigDNdtR7'
    + 'FBq85nZ6lwY4sSdoLJBEmsQU_KQVgv4ydjw-3ze6azPUcJmgP2k5f--WLwS0CG_QiGPZGLlZqzK33wxD_dUabJzOzm6LmSxrRwE4'
    + 'F98cmlsC3Ilc2GaHTHHlxrEf-wlx1AkPjfHxy1eJD_9XFdvampXiAYfDhXgvPsENLBaCiiTKqaSbcg';
  TokenUnsigned = 'eyJhbGciOiJub25lIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFtcGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1'
    + 'YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEg'
    + 'TG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5OTk5OTAwLCJleHAiOjE4MDAwMDM2MDB9.AA';
  TokenSharedSecret = 'eyJhbGciOiJIUzI1NiIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFtcGxlIiwiYXVkIjoi'
    + 'c2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQi'
    + 'OnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5OTk5OTAwLCJleHAi'
    + 'OjE4MDAwMDM2MDB9.hi_Ia0ZuN2XkbgrrIPMcR4GOstDBoA0Fq60hxYydP7M';
  TokenChangedPayload = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoibWFsbG9yeUBleGFtcGxlLmNvbSIs'
    + 'ImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJuYW1lIjoiQWRhIExvdmVsYWNlIiwibm9uY2UiOiJub25jZS1kaS1wcm92YSIsImlhdCI6'
    + 'MTc5OTk5OTkwMCwiZXhwIjoxODAwMDAzNjAwfQ.g-rheLUHjTAEg_6cuxfLfr-GLzQ2SPvRe7oeDbWUUwsc-q6aMrSk8smsTFAEd'
    + 'eU5kxIxNHpLQa7-4hWkQz0lRY7EuNDxWX0LRVPvAlXkPan170cRFEJSq0OlGsdC_IH8IP7Ra71Vd1-oAvflgeY9pSZoYAL-1MQVx'
    + 'D1kOaUnqfW8htXGH6DatuigOrcB2rspPvqAIDaFh2gPZJzY0WR0ELBh-Cv2UKuL88cT1lHKE3675UAYSJb3IMpNFqkG01M5wIOLb'
    + '1sHP5yR2shkgp1WSx91elJeDQlUnsD9zbskaHzpbMBwvuQNp06LBMO26OVUILSDQ_8pCWGCGHl7PXr08w';
  TokenSignedByAnother = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0xIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5'
    + 'OTk5OTAwLCJleHAiOjE4MDAwMDM2MDB9.pZ-im1wzGl6YA0BIx4nfZBxGNnXkuEVvtjIA7NOfswvSxe3GoLOlXvdTIq_h2ktoGkc'
    + '5puAUHdXurwv94rLXTx9CD0yH_CsI6gWrpEo8NbikvZAQqCGnEaOC5PhityNdtMpX7R0P1EkQWdYTDUU1N6SnCr3loebYwFPEXN4'
    + 'dg04PJ_uRztHUlbnHdz2pLrPAxwjJ5ebJUwz3KTEpYnK56aSprHM8h9_SkMxCxowTEUvAIQgu4nWWyd4tGYQARUzNm-Id2FTuBO7'
    + 'PFl4w3-hbq05fjRWR0U_LGEKXla6VNlxa5RmyZcvK7FpdytUO8gX1xoJGF-RDrcLKggvYbqttxA';
  TokenNewKey = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImNoaWF2ZS0yIn0.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFt'
    + 'cGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1h'
    + 'aWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGEgTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5'
    + 'OTk5OTAwLCJleHAiOjE4MDAwMDM2MDB9.aYE4ar5DRUFXIoDm_R1wfb9Gcf67OUdgicSLzCzcSyjiHnbipzUOmRk9lDVsYIfgJD3'
    + 'UuwTmdc3DYD09uf5IiA2NgT-9wk14_PsCRWUESBkTmAnmARG8-1uAsY5Vk4fM2W6f05gOFZ6EwaPlpBvGaXDjglcoLc81Bf_Jlmt'
    + 'KJ4rBJbL_E-ZCd0McRHnZSiu4C0OgCqiZmG4mbFKkr6xv5Je36TQy2cJ6lI3LZBJe3AHqArrn4tErJYyCNTjb5sQmWnAKgvaw5Cm'
    + 'w1uDV1BrhwyabmWEgs94P-jpjpa5tdchMnelqyYyVPnzI-DnajJJDfG_x6bR-SbgdW7KVFR-sgw';
  TokenNoKeyName = 'eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2Zvcm5pdG9yZS5leGFtcGxlIiwiYXVkIjoic2l0by1kaS1wcm92YSIsInN'
    + '1YiI6InV0ZW50ZS00MiIsImVtYWlsIjoiYWRhQGV4YW1wbGUuY29tIiwiZW1haWxfdmVyaWZpZWQiOnRydWUsIm5hbWUiOiJBZGE'
    + 'gTG92ZWxhY2UiLCJub25jZSI6Im5vbmNlLWRpLXByb3ZhIiwiaWF0IjoxNzk5OTk5OTAwLCJleHAiOjE4MDAwMDM2MDB9.UfLqWz'
    + 'ObXkbRnNjmf-LcdOJwDOZv_XeGxNJ1-nwbSX2mOwExxZfVKGklbRihnss10enazMnlWZ_BGWQJ_c1Lll66W8K0JsdAKtyWJ8Hk_x'
    + 'q20ZjgIqOW9y25WBT7uEPP1S-sep0Gfw0fvzA-F1Zfv1llLnF5M_qcNu5uwZF7BoJv2EW_BDXZ-Ke5B3_PVVdEKjw_dy1KeU9fuq'
    + 'bTxVOnj9ThBYMkmRCXUnXJC6J_sumz0fH0-4rMh2DhJYl0yAKNtnxaOH900zjv2NBK7zGSUeKo2hXjNLUs5FwRI2Zfgz-i95ztKk'
    + 'wI62QVZyD6YsXEpWVwkKMkEuwuWfM_I5dJfQ';
  DocumentGood = '{"issuer":"https://fornitore.example","authorization_endpoint":"https://fornitore.example/entra",'
    + '"token_endpoint":"https://fornitore.example/token","jwks_uri":"https://fornitore.example/chiavi"}';

function OneKey(const KeyName, Modulus: string): string;
begin
  Result := '{"kty":"RSA","use":"sig","alg":"RS256","kid":"' + KeyName + '","n":"' + Modulus + '","e":"AQAB"}';
end;

function TTestProvider.ClockSeconds: Int64;
begin
  Result := Moment;
end;

function TTestProvider.HowMany(const Piece: string): Int;
var
  Index: Int;
begin
  Result := 0;
  for Index := 0 to Requests.Count - 1 do
    if Pos(Piece, Requests[Index]) >= 0 then
      Result := Result + 1;
end;

function TTestProvider.Fetch(const Method, Address, Body, Authorization: string; out Status: Int; out Answer: string): Boolean;
begin
  Requests.Add(Method + ' ' + Address + ' [' + Body + '] [' + Authorization + ']');
  Status := 200;
  Answer := '';
  Result := not Silent;
  if Silent then
    Exit;
  if Pos('/.well-known/openid-configuration', Address) >= 0 then
    Answer := Document
  else if Pos('/chiavi', Address) >= 0 then
    Answer := Keys
  else if Pos('/token', Address) >= 0 then
  begin
    Status := TokenStatus;
    Answer := TokenAnswer;
  end
  else
    Status := 404;
end;

function TOidcTests.Provider: TTestProvider;
begin
  Result := TTestProvider.Create('https://fornitore.example', 'sito-di-prova', 'segreto del sito', 'https://sito.example/accesso/torna');
  Result.Moment := VectorsNow;
  Result.Requests := TList<String>.Create();
  Result.Document := DocumentGood;
  Result.Keys := '{"keys":[' + OneKey('chiave-1', KeyOneN) + ']}';
  Result.TokenStatus := 200;
  Result.TokenAnswer := '{"access_token":"x","token_type":"Bearer","id_token":"' + TokenGood + '"}';
end;

function TOidcTests.Refusal(Client: TOidcClient; const Token: string): string;
begin
  Result := 'accepted';
  try
    Client.CheckIdToken(Token, 'nonce-di-prova');
  except
    on Problem: EOidc do
      Result := Problem.Message;
  end;
end;

{ RFC 4648, section 10, and the example of RFC 7636 (appendix B) for the hash of the Verifier. }
procedure TOidcTests.Base64ForAddresses;
var
  Bytes: string;
begin
  AssertEquals('', AuthBase64UrlEncode(''));
  AssertEquals('Zg', AuthBase64UrlEncode('f'));
  AssertEquals('Zm8', AuthBase64UrlEncode('fo'));
  AssertEquals('Zm9v', AuthBase64UrlEncode('foo'));
  AssertEquals('Zm9vYmFy', AuthBase64UrlEncode('foobar'));
  AssertEquals('-_8', AuthBase64UrlEncode(Chr(251) + Chr(255)));
  AssertTrue('foobar', AuthBase64UrlDecode('Zm9vYmFy', Bytes) and (Bytes = 'foobar'));
  AssertTrue('fo', AuthBase64UrlDecode('Zm8', Bytes) and (Bytes = 'fo'));
  AssertTrue('f', AuthBase64UrlDecode('Zg', Bytes) and (Bytes = 'f'));
  AssertTrue('high bytes', AuthBase64UrlDecode('-_8', Bytes) and (Length(Bytes) = 2) and (Bytes[0] = 251) and (Bytes[1] = 255));
  AssertTrue('empty', AuthBase64UrlDecode('', Bytes) and (Bytes = ''));
  AssertTrue('plus', not AuthBase64UrlDecode('+_8', Bytes));
  AssertTrue('equals sign', not AuthBase64UrlDecode('Zg==', Bytes));
  AssertTrue('impossible length', not AuthBase64UrlDecode('Zm9vY', Bytes));
  AssertTrue('space', not AuthBase64UrlDecode('Zm 8', Bytes));
  AssertEquals('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', OidcPkceChallenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'));
  AssertEquals('a%20b%2Fc%3Fd%3De%26f-g.h_i~j%C3%A8', OidcEncode('a b/c?d=e&f-g.h_i~jè'));
end;

procedure TOidcTests.ReadingAToken;
var
  Jwt: TJwt;
  Problem: TJwtProblem;
  ModulusOne, ModulusTwo, Exponent: string;
  Number: Int64;
begin
  AssertTrue('it reads', JwtRead(TokenGood, Jwt, Problem));
  AssertTrue('no problem', Problem = jpNone);
  AssertEquals('RS256', Jwt.Algorithm);
  AssertEquals('chiave-1', Jwt.KeyId);
  AssertEquals('ada@example.com', Jwt.Text('email'));
  AssertEquals('', Jwt.Text('missing'));
  AssertEquals('', Jwt.Text('exp'));
  AssertTrue('exp', Jwt.Number('exp', Number) and (Number = VectorsNow + 3600));
  AssertTrue('a missing number', not Jwt.Number('missing', Number));
  AssertTrue('a text is not a number', not Jwt.Number('email', Number));
  AssertTrue('verified', Jwt.Flag('email_verified'));
  AssertTrue('a text is not true', not Jwt.Flag('email'));
  AssertTrue('audience', Jwt.AudienceHas('sito-di-prova') and not Jwt.AudienceHas('altro-sito') and not Jwt.AudienceHas(''));
  AssertEquals(1, Jwt.AudienceCount());
  AssertEquals(256, Length(Jwt.Signature));
  { the signature: right with the key of who signed, and only with that one }
  AssertTrue('modulus', AuthBase64UrlDecode(KeyOneN, ModulusOne) and AuthBase64UrlDecode(KeyTwoN, ModulusTwo)
    and AuthBase64UrlDecode('AQAB', Exponent));
  AssertTrue('signed', JwtSignedRs256(Jwt, ModulusOne, Exponent));
  AssertTrue('another key', not JwtSignedRs256(Jwt, ModulusTwo, Exponent));
  AssertTrue('short key', not JwtSignedRs256(Jwt, Copy(ModulusOne, 0, 128), Exponent));
  AssertTrue('empty key', not JwtSignedRs256(Jwt, '', ''));
  AssertTrue('changed payload: it reads', JwtRead(TokenChangedPayload, Jwt, Problem));
  AssertEquals('mallory@example.com', Jwt.Text('email'));
  AssertTrue('changed payload: the signature does not match', not JwtSignedRs256(Jwt, ModulusOne, Exponent));
  AssertTrue('two audiences', JwtRead(TokenTwoAudiences, Jwt, Problem) and (Jwt.AudienceCount() = 2)
    and Jwt.AudienceHas('sito-di-prova') and Jwt.AudienceHas('altro-sito') and not Jwt.AudienceHas('terzo'));
  AssertTrue('verified as a text', JwtRead(TokenVerifiedAsText, Jwt, Problem) and Jwt.Flag('email_verified'));
  { unsigned: it can be read (alg none), but no key signs it }
  AssertTrue('unsigned', JwtRead(TokenUnsigned, Jwt, Problem) and (Jwt.Algorithm = 'none')
    and not JwtSignedRs256(Jwt, ModulusOne, Exponent));
  AssertTrue('empty', not JwtRead('', Jwt, Problem));
  AssertTrue('empty: the problem', Problem = jpEmptyOrTooLong);
  AssertEquals('empty or too long', JwtProblemText(Problem));
  AssertTrue('long', not JwtRead(DupeString('a', JwtMaxLength + 1), Jwt, Problem));
  AssertTrue('two pieces', not JwtRead('abc.def', Jwt, Problem));
  AssertTrue('two pieces: the problem', Problem = jpNotThreePieces);
  AssertTrue('four pieces', not JwtRead('a.b.c.d', Jwt, Problem));
  AssertTrue('empty signature', not JwtRead('abc.def.', Jwt, Problem));
  AssertTrue('empty piece', not JwtRead('abc..def', Jwt, Problem));
  AssertTrue('header', not JwtRead('abc.def.ghi', Jwt, Problem));
  AssertTrue('header: the problem', Problem = jpHeader);
  AssertTrue('payload', not JwtRead(AuthBase64UrlEncode('{"alg":"RS256"}') + '.' + AuthBase64UrlEncode('[1]') + '.AAAA', Jwt, Problem));
  AssertTrue('payload: the problem', Problem = jpPayload);
  AssertEquals('', Jwt.Text('email'));
  AssertTrue('signature', not JwtRead(AuthBase64UrlEncode('{"alg":"RS256"}') + '.' + AuthBase64UrlEncode('{}') + '.A+', Jwt, Problem));
  AssertTrue('signature: the problem', Problem = jpSignature);
end;

procedure TOidcTests.CheckingAnIdentityToken;
var
  Client: TTestProvider;
  Claims: TOidcClaims;
begin
  Client := Provider();
  Claims := Client.CheckIdToken(TokenGood, 'nonce-di-prova');
  AssertEquals('https://fornitore.example|utente-42|ada@example.com|Ada Lovelace',
    Claims.Issuer + '|' + Claims.Subject + '|' + Claims.Email + '|' + Claims.Name);
  AssertTrue('verified', Claims.EmailVerified);
  Claims := Client.CheckIdToken(TokenNotVerified, 'nonce-di-prova');
  AssertTrue('not verified', (Claims.Email = 'ada@example.com') and not Claims.EmailVerified and (Claims.Name = ''));
  AssertTrue('verified as a text', Client.CheckIdToken(TokenVerifiedAsText, 'nonce-di-prova').EmailVerified);
  AssertEquals('accepted', Refusal(Client, TokenTwoAudiences));
  AssertEquals('accepted', Refusal(Client, TokenNoKeyName));
  AssertEquals('OpenID: ID token requested by someone else ("azp")', Refusal(Client, TokenTwoAudiencesNoAzp));
  AssertEquals('OpenID: ID token requested by someone else ("azp")', Refusal(Client, TokenAzpOfAnother));
  AssertEquals('OpenID: ID token not meant for this client', Refusal(Client, TokenOtherAudience));
  AssertEquals('OpenID: ID token from another issuer ("https://altro.example")', Refusal(Client, TokenOtherIssuer));
  AssertEquals('OpenID: ID token expired or without expiry', Refusal(Client, TokenExpired));
  AssertEquals('OpenID: ID token expired or without expiry', Refusal(Client, TokenNoExpiry));
  AssertEquals('OpenID: ID token without a date or with a future date', Refusal(Client, TokenFutureDate));
  AssertEquals('OpenID: ID token not valid yet', Refusal(Client, TokenNotYetValid));
  AssertEquals('OpenID: ID token with a "nonce" that is not ours', Refusal(Client, TokenOtherNonce));
  AssertEquals('OpenID: ID token without a subject', Refusal(Client, TokenNoSubject));
  AssertEquals('OpenID: ID token signed with "none": only RS256 is accepted', Refusal(Client, TokenUnsigned));
  AssertEquals('OpenID: ID token signed with "HS256": only RS256 is accepted', Refusal(Client, TokenSharedSecret));
  AssertEquals('OpenID: ID token: the signature is not the provider''s', Refusal(Client, TokenChangedPayload));
  AssertEquals('OpenID: ID token: the signature is not the provider''s', Refusal(Client, TokenSignedByAnother));
  AssertEquals('OpenID: ID token: not a signed JWT (three pieces separated by a dot)', Refusal(Client, 'non-un-token'));
  { our nonce is another one, or there is none }
  AssertEquals('accepted', Refusal(Client, TokenGood));
  try
    Client.CheckIdToken(TokenGood, '');
    Fail('an empty nonce must not pass');
  except
    on Problem: EOidc do
      AssertEquals('OpenID: ID token with a "nonce" that is not ours', Problem.Message);
  end;
  { the clock: the allowed difference is one minute, either way }
  Client.Moment := VectorsNow + 3600 + 59;
  AssertEquals('accepted', Refusal(Client, TokenGood));
  Client.Moment := VectorsNow + 3600 + 60;
  AssertEquals('OpenID: ID token expired or without expiry', Refusal(Client, TokenGood));
  Client.Moment := VectorsNow - 100 - 60;
  AssertEquals('accepted', Refusal(Client, TokenGood));
  Client.Moment := VectorsNow - 100 - 61;
  AssertEquals('OpenID: ID token without a date or with a future date', Refusal(Client, TokenGood));
  Client.Moment := VectorsNow;
  Client.Leeway := 2000;
  AssertEquals('accepted', Refusal(Client, TokenExpired));
  { the keys read just once for all these checks; the document twice, because the clock
    moved forward by more than an hour }
  AssertEquals(2, Client.HowMany('/.well-known/openid-configuration'));
  AssertEquals(1, Client.HowMany('/chiavi'));
end;

{ The provider changes its keys: a token signed with a key we do not know makes us read
  them again, but no more than once a minute. }
procedure TOidcTests.KeysThatChange;
var
  Client: TTestProvider;
begin
  Client := Provider();
  AssertEquals('accepted', Refusal(Client, TokenGood));
  AssertEquals('OpenID: ID token: the provider has no key "chiave-2"', Refusal(Client, TokenNewKey));
  { no second reading yet: the keys had just been read }
  AssertEquals(1, Client.HowMany('/chiavi'));
  Client.Moment := VectorsNow + 61;
  AssertEquals('OpenID: ID token: the provider has no key "chiave-2"', Refusal(Client, TokenNewKey));
  AssertEquals(2, Client.HowMany('/chiavi'));
  { now the provider publishes the second one too }
  Client.Keys := '{"keys":[' + OneKey('chiave-1', KeyOneN) + ',' + OneKey('chiave-2', KeyTwoN) + ']}';
  AssertEquals('OpenID: ID token: the provider has no key "chiave-2"', Refusal(Client, TokenNewKey));
  AssertEquals(2, Client.HowMany('/chiavi'));
  Client.Moment := VectorsNow + 122;
  AssertEquals('accepted', Refusal(Client, TokenNewKey));
  AssertEquals(3, Client.HowMany('/chiavi'));
  AssertEquals('accepted', Refusal(Client, TokenGood));
  { with two keys, a token without a key name could be anybody's }
  AssertEquals('OpenID: ID token: the provider has no key ""', Refusal(Client, TokenNoKeyName));
  { a key with the same name but somebody else's: the signature does not match }
  AssertEquals('OpenID: ID token: the signature is not the provider''s', Refusal(Client, TokenSignedByAnother));
  { keys that are not RSA, or are for encryption, do not count }
  Client := Provider();
  Client.Keys := '{"keys":[{"kty":"EC","kid":"chiave-1","crv":"P-256","x":"AA","y":"AA"},{"kty":"RSA","use":"enc","kid":"chiave-1","n":"'
    + KeyTwoN + '","e":"AQAB"},' + OneKey('chiave-1', KeyOneN) + ']}';
  AssertEquals('accepted', Refusal(Client, TokenGood));
  Client := Provider();
  Client.Keys := '{"chiavi":[]}';
  AssertEquals('OpenID: provider keys: the "keys" list is missing', Refusal(Client, TokenGood));
  { after an hour the document is read again }
  Client := Provider();
  AssertEquals('accepted', Refusal(Client, TokenGood));
  Client.Moment := VectorsNow + 3599;
  Client.Leeway := 100000;
  AssertEquals('accepted', Refusal(Client, TokenGood));
  AssertEquals(1, Client.HowMany('/.well-known/openid-configuration'));
  Client.Moment := VectorsNow + 3600;
  AssertEquals('accepted', Refusal(Client, TokenGood));
  AssertEquals(2, Client.HowMany('/.well-known/openid-configuration'));
end;

procedure TOidcTests.TheWholeExchange;
var
  Client: TTestProvider;
  Verifier, Address: string;
  Claims: TOidcClaims;
begin
  Client := Provider();
  Verifier := 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  Address := Client.AuthorizationUrl('stato di prova', 'nonce-di-prova', Verifier);
  AssertEquals('https://fornitore.example/entra?response_type=code&client_id=sito-di-prova'
    + '&redirect_uri=https%3A%2F%2Fsito.example%2Faccesso%2Ftorna&scope=openid%20email%20profile&state=stato%20di%20prova'
    + '&nonce=nonce-di-prova&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256', Address);
  Claims := Client.Redeem('codice/1', Verifier, 'nonce-di-prova');
  AssertEquals('utente-42', Claims.Subject);
  { the requests: the document, the exchange, the keys. In the exchange the secret goes in the
    header, with name and secret URL-encoded; the code and the Verifier in the body }
  AssertEquals(3, Client.Requests.Count);
  AssertEquals('POST https://fornitore.example/token [grant_type=authorization_code&code=codice%2F1'
    + '&redirect_uri=https%3A%2F%2Fsito.example%2Faccesso%2Ftorna&code_verifier=' + Verifier + '] [Basic '
    + Base64Encode('sito-di-prova:segreto%20del%20sito') + ']', Client.Requests[1]);
  { a provider that wants the secret in the body }
  Client := Provider();
  Client.Document := Copy(DocumentGood, 0, Length(DocumentGood) - 1) + ',"token_endpoint_auth_methods_supported":["client_secret_post"]}';
  Client.Redeem('codice', Verifier, 'nonce-di-prova');
  AssertEquals('POST https://fornitore.example/token [grant_type=authorization_code&code=codice'
    + '&redirect_uri=https%3A%2F%2Fsito.example%2Faccesso%2Ftorna&code_verifier=' + Verifier
    + '&client_id=sito-di-prova&client_secret=segreto%20del%20sito] []', Client.Requests[1]);
  { an authorization address that already has a query }
  Client := Provider();
  Client.Document := ReplaceAll(DocumentGood, '/entra"', '/entra?lingua=it"');
  AssertEquals('https://fornitore.example/entra?lingua=it&response_type=code&client_id=', Copy(Client.AuthorizationUrl('s', 'n', Verifier), 0, 71));
  { what is asked for can be changed }
  Client.Scope := 'openid';
  AssertTrue('scope', Pos('&scope=openid&state=s&', Client.AuthorizationUrl('s', 'n', Verifier)) >= 0);
  try
    Client.AuthorizationUrl('s', 'n', 'corto');
    Fail('a short Verifier must not pass');
  except
    on Problem: EOidc do
      AssertEquals('OpenID: State, Nonce and a Verifier of at least 43 characters are required', Problem.Message);
  end;
end;

function Failure(Client: TTestProvider): string;
begin
  Result := 'accepted';
  try
    Client.Redeem('codice', 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk', 'nonce-di-prova');
  except
    on Problem: EOidc do
      Result := Problem.Message;
  end;
end;

procedure TOidcTests.AProviderThatAnswersBadly;
var
  Client: TTestProvider;
  Created: string;
begin
  Client := Provider();
  Client.TokenStatus := 400;
  Client.TokenAnswer := '{"error":"invalid_grant","error_description":"code not valid or already used"}';
  AssertEquals('OpenID: code exchange: the provider answered 400 (invalid_grant code not valid or already used)', Failure(Client));
  Client.TokenAnswer := '<html>errore</html>';
  AssertEquals('OpenID: code exchange: the provider answered 400', Failure(Client));
  Client.TokenStatus := 200;
  AssertEquals('OpenID: code exchange: the answer is not a JSON object', Failure(Client));
  Client.TokenAnswer := '{"access_token":"x"}';
  AssertEquals('OpenID: code exchange: "id_token" is missing from the answer', Failure(Client));
  Client.TokenAnswer := '{"id_token":"' + TokenOtherNonce + '"}';
  AssertEquals('OpenID: ID token with a "nonce" that is not ours', Failure(Client));
  Client.TokenAnswer := '{"id_token":"' + DupeString('a', OidcMaxAnswer) + '"}';
  AssertEquals('OpenID: code exchange: answer too long', Failure(Client));
  try
    Client.Redeem('', 'v', 'n');
    Fail('without a code');
  except
    on Problem: EOidc do
      AssertEquals('OpenID: the provider gave no code', Problem.Message);
  end;
  { no answer }
  Client := Provider();
  Client.Silent := True;
  AssertEquals('OpenID: provider document: no answer from the provider', Failure(Client));
  { a document about somebody else, or with addresses that are not encrypted }
  Client := Provider();
  Client.Document := ReplaceAll(DocumentGood, '"issuer":"https://fornitore.example"', '"issuer":"https://altro.example"');
  AssertEquals('OpenID: the provider document declares the issuer "https://altro.example", expected "https://fornitore.example"', Failure(Client));
  Client := Provider();
  Client.Document := ReplaceAll(DocumentGood, 'https://fornitore.example/token', 'http://fornitore.example/token');
  AssertEquals('OpenID: token_endpoint is not an https address ("http://fornitore.example/token")', Failure(Client));
  Client.AllowHttp := True;
  AssertEquals('accepted', Failure(Client));
  Client := Provider();
  Client.Document := '{"issuer":"https://fornitore.example"}';
  AssertEquals('OpenID: authorization_endpoint is not an https address ("")', Failure(Client));
  { a provider in clear text is not admitted, except for tests }
  Client := TTestProvider.Create('http://127.0.0.1:9', 'sito', 'segreto', 'https://sito.example/torna');
  Client.Requests := TList<String>.Create();
  AssertEquals('OpenID: provider document is not an https address ("http://127.0.0.1:9/.well-known/openid-configuration")', Failure(Client));
  AssertEquals(0, Client.Requests.Count);
  { the issuer with a trailing slash (as some providers have it): the document is where it must be }
  Client := TTestProvider.Create('https://fornitore.example/', 'sito-di-prova', 'segreto', 'https://sito.example/torna');
  Client.Requests := TList<String>.Create();
  Client.Document := DocumentGood;
  AssertEquals('OpenID: the provider document declares the issuer "https://fornitore.example", expected "https://fornitore.example/"', Failure(Client));
  AssertEquals('GET https://fornitore.example/.well-known/openid-configuration [] []', Client.Requests[0]);
  Created := '';
  try
    TOidcClient.Create('', 'sito', 'segreto', 'https://sito.example/torna');
  except
    on Problem: EOidc do
      Created := Problem.Message;
  end;
  AssertEquals('OpenID: the issuer, the client id and the redirect address are required', Created);
end;

initialization
  RegisterTest(TOidcTests);

end.
