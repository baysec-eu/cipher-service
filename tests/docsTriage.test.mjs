// File triage tests (PDF, LNK, EML, MSG, TNEF). Run: node tests/docsTriage.test.mjs
// Generated fixtures (gzip + base64). Sources: hand-built PDF/LNK/EML/TNEF (scripts in the
// fileTriage scratch dir), qpdf-encrypted / object-stream variants, a public .msg and .lnk test sample.
const FIX = {
  'evil.pdf': 'H4sIAAAAAAACE21V3W4jNRRGAiTIxfIKllaVpoh2/DO2Z1alkG0amm53W5p2kWj3wuOfZnaTcTRxqpQn4IYXQLwAb8FlYbvigjeAJ0BccYfnp91ZptbEST6fc/yd8x171o4Gww20yXtrf/71+x89BCCw6cve1hYIT67mGoQ7wompvQDhkbjQC4C9wTEID+c670uX2RxENfJMzPxy6bc7S7VSWg2zaYPUa2dBll/aTOrNuTKbeqXXAS19X4Dt7fIJ+7KwQ1vMKp9hpqfKOzWrPZ2rkhjuEKx5hU+y0prUAcMdu8wdQC1Hcq9jORfamzZ5PdUqE4/tCpxBDzCEAU+wj9fPc+t8/LiJ3+9XJA+reQzCA7HM5QSE32R5zR4EcqbqJMMjEIQSSDGVNVCn+05aUYddU90y+L64FGNZZHPnf49BUlF960s7vlXl51pWPDpFD0/vRXeHDXPWxAfhQC8kCEa16XprS9bZsi16RcDpwn9PhdMDLa3y4IHOL9wEUFwVXczq3hhn32mAIG7qsXCFFrPe6qd/fvjxly8//ujX68+eB8Fvh+H+zenes5vXr8Ov9/ZPg0/fjK9vxvO/P3l+/eZw9OF73//74OeSXOPe0OQtmv2lm9gCBE/FdGqLK5/wjjd1JbQnclXKVFi1lJ528FhcLbQ80Qt3a+alGPhUQDB4hCFmEEGEMPTjW29xkjmf9NZwdziEkEYQMgohJ/4TtTWOuxqXXeVLsExd9f8gy1+B8FhLV/cfKp+y227b7PR4VE/BxLn5ozDUl9nU6ydm86kOV1+Iz9H6u42VtDZtVDkL++Od0WhPr26Vacn04k4njJKWIDxOJKJSSARFTHxuEkIFqZFJRClmCEUoiowUTJMUasOhIkimLJacsohEKqIJNMqkJjKCxzhlVMUaQoGpTCQWkcYpxIIqRQilMTQRFCLRRCdYKobiGHMa+5EmPFKaM0k4wVxEkhmGOCFpbEyUUKQZoUJzGWtsqEmISLDfhSqcqEhorGDKU8OFiSFBTEqMDd7u9g2Crao9jMRDhu5OYGBTs1xIX7CyZ7wmX9kTe1ydtHM/hHNCvtLF+fli4m+W83NlZXnI2qdnVWjT89KiHrwbgFFKKDDgDkP+XFcr+R2GOOtgmJAORhLUwSLaxSjrxuP3xIt5l0uS4P9jiMDWHq4Q/i4oem8POfK9bW15LVd37Sg3FvDby2zhROGqyiCSsN7a2u7hsHf05P0PxNy/a/zNsqH8m2hDGN/CG9qa/wDZiNB6uQYAAA==',
  'objstm.pdf': 'H4sIAAAAAAACE1MNcHHTNdQz51Ld/33RPy5DBQOF/KQsLhsbBf2QyoJUBX3/pKzgklwFfZ/UvPSSDAUTEwMFfbfMnJLUIiCdk1iS6pKanJ8CVOinYA6SKSouUQCqsbPjKi4pSk3M5aqYkzsx2v+2gcjx+981zyVXHCybtExXa66Tt4lEzypWX6lbzYV+K7ce6RNanrXfdp+Kx+QTRyed/1r+T52Ni3NDCZ/mhkomYY8gLkmVzZw+inNTDZp7VO+LcSvszChdeFvqztIJEVNl9xyKj9Br/PPItOxeYfT+xMikyBNZG1jua7sEyW4Vqbg55be3zcPWt86J0lo7lPx5V8VIrJz6tEBu08P3Zqac058XNzuE3fngtf82C//WS3uNDjT8mSKnLuvFd3HhAYHZz+c9PznfWoF/T/gjhifbQxLVOlxi2Uw2NXZwCOwROiggIZu2borZuus5b752LH1i/isl98o+ye5Eq/656Yejt9T8930ww23Jb9kzzec/3fmsfL8zzCyNR/aKRNP1G5wd75q6xD5uk9gg+dVUJuZj6xlnw/0T2VgnTF+/yG1iVfEFXZf+PatKqrfdXC2283BEcbPA2vVJUulTAo8lZc23T27x/nUw9OWW7NKb3FvapOveBdgkp8u0mYgeSur/bbt08pRLOU4vTTbW7/qTY6/3PLVavO9Fgk+xK4dcaqpn5d0QD7/7P00/eytGi6QJzPt5/tS+1/d75v90XFU/P2nX3p128gK7L3Sm5qVAYxDIAqUJS6S0AU0NhgaW2FMDcvSLnjrI1WzAw3Ah/qRrUKKIiP+pPGu+77yGpzOOhzn7uk74+/vLrwrt1BsPuFRPHlryaINW7GXTCH6HVfPsJp1N7FCP6Oie7vs8x9yoyic/sdi6/8tUueSo5yceff1pNekB66W5Xo8ubN9f9YNZ7IzSJww3GxogORprsg1ILErMLVYAyQdnVqUCvWQEdD0s9bvmJqWmpKSmALWmwn1taoTiv8+9sw44cHKcPKETpqFxyl/f60yoh9+Z06f1Az28QjW0zgafOBNc8JE/7MRZf09Who6ffCsxnYmZ7yKCUtPgNhqb43A9hAb6AeoF5/yc0ty8YgUToMeKUlMyk0vyixQMIT4KV4hWMFQwAuJYBX3PvLR8YIY1UAhS0A/Kzy8BioPZkDAwAipwUYi2MbSwsDQ2sLRMSTRISTVIMk5LTDNIsTBJSzYzSUkzszSxI6wiFiWskpMYmNTc2OoEPnY2cp5IPuL7J/3SL9aUXMZVyTHnGBhCLrMs5sIIneKSxKKSiqLUNC5LAyMuVVVXfzcuAJo+5Vy4BAAA',
  'rc40.pdf': 'H4sIAAAAAAACE41UT2hcRRiPB6nsQdRDIVB1elhBpd03/97MkHU1JruSNpq4m6bUoDhvZl6yunkvvH2pTS9FEOqlhoIHsSg0giiexD9YLx4KQgRvlSBeAj0ohULwoIeC+L33NtlXtqC7y8L8vvm++c3v+81XnZ9uHcPHRaX6w99b/1Qw8lAcvFGp11Ft0iRxK05WUbZodV3P9tESehU1Gqj2kl51/TzQXA2ctc62ur0BUsSWUN1obA2RInCcMEsww6GiyjIvCCVnDUThsHZRMKs5t+aiSZN24wixPFKb18tQiReLhY01h2pTOtW9eBkSKi6yGVVSpryersQJqkvsKR0QTgMTGAG1pxKns8rTOnUQlpyEXCjfl6F0yrhAe4QGRFIWGheGjO+n5MUYFFPEAjafxHbduAx0ngoc1RRb7bSRWrosaaGb9uAASpQwAlvOrAF5nA2y6JAzLXGedn2D6lbokFGBFcbMYKjUbBW6Iz+/fiYQIOFd2zRxnIaYCStI6ARr7KuUN2PNGVQ79T+ShrxYideJDhKF8h1Y6LO6Y5LuWrp/xKBTw1xeyp2K16MUYVQ72c1NIwedHuQWfR2m+qVUoJ6CwLVWD1o17Uxs84RErxbu6nTPO4Q9kitSlCtbENVmXbScriCe7aj0U+jiauXGo80zO7/93O+dHbt99c59fPPad9745Zc3v3nyyIX6H++KWbPz0V/Hr11//9kHf39iMfzw8692PwZug+wBS1FiOTgEbHZvxsOjJ8bGT6JPb2xevPTIw60L9Nafrzx0e+vw9uPPfV994cwvV+7fuXm09u0HX5xo9ncnnrm8PTcmph745PChiYXqrUveexffGf+pJxePJBv06OLe6z++hXe37jx9dXn819dufvbU3qG9qS8fu3L6/Nj1zbfb21+7Ec6y/DgmcwHnChnhDno9MiuodrobDaxWV5qFVFDPGUw1yQwPzvQZFlRYJz0BYSkwCTzSGLzarAuTURSnWZvVfptfdLarn4/PAebB18cECUWyCHTSgTXuetOZHUpuUGXO+2RPtWeKP3AzxkR4zgVEU6NCTyrOeRgEUvk64IQKomHEaI6ZrxRTWBUs286kAz44/wGbznqQ5hRmu9GbB87OrlPig7172LOT6sjqxB5YgXm5tEYRRogvRaiNc770HegZYi/gRliPCSo9TjGMH+GIc6A0xsZXzjBGuAD+uebHGNBFBC4M18UeDEuqPaq1E84TsN+GHO7PrO87GGVaGOkLqI997VtfEG4whzZ5AfGDbPgtwkscXudc4sIKCIAr3sEH+ZxTjkJ0gGHoUB6JDjCs2AhGxSjGiT+KyVHMZ6NnSIxHMKVGMIzFKEbLnNNEwzRIcvvMRGGMSOG4dhxng6mYa/kogSk1M42W6lhKbB02gsEoASLK+IwZon0lLHVON/57BziqGZlkA6Zkbpp2MQd0kuaiQ9tJpVptzrUq/wIYUcz8dwcAAA==',
  'rc128.pdf': 'H4sIAAAAAAACE4VUfVBUVRRHF9FZzWg08Wuaa7SiJe773PcerYwIbIMYIquAMObc9+596277gbuPXFgxcfzALL8CNMMGFT+wKW1Sm4kEnaDM0tI0yGT8QFRMhpApVymnC8soM9j01333nvN+53fO75xjSE+yxNLTBb2h7v7uR3oaUMAjO/RmMzAmKF6PxeN1gZ6LxY6dyAdywSIQHw+MadCFfb2GZJeMEcLIYnf2vYRsucDMmkQG8xLioIhZTkQChVSVEjBHCRItxAMTCZYRAuzBnJuH3QmKZve4Ad9rMaZDG0FiQ5f5BXkYGBOhBp0eG/lBj92ohyrTj3LIZ67ssGouYJyD3TZtCWAFtoe/U8NecjqhhpOw4kHEMY1QIBavTwMs2wPp07wYuvTZNmvFwuJvMjur1Mg91fVtjvJPh9WPLP2lY1MsNz7rV7yyO7mjfcjhib64SYOfD6Qucb14+NDq8zOMM1cMzZ6xOcA1Rt2dtWR/oClx7b3PTpwb2rr7eErSQ9+rnVGTGka+hSrylNSuMR9VNd26v3PW8HVNbvsiue7O2zesyc/J696pqV79wq332yPZHbWx1uPDVoJNhuhRow1Typ4tvxmeMujRtpfq/fOiXWeOFucsLKiL2FB5snzLeeXeJxNrlnecGoEuNBuaUGRheG7YNHP3/iE1xVeaZy8Ynhn05+xt/bb89zGruh5GvNtx7GP/ynDj+rhG+9+81Zkxjdpr5Z/ZMfWgvOy0/e42+3l+XKkUVj7WdvKrazm1/wzXVR0K+E9S/qW7TT9vORi168OjmVNjAo6MsY7KmFJ3e0l005Gx2/1xr48ft3rdn66NhdUToi7HpRQGJ5UNc6cubji1LCewc8/ofH23AtsanEmzb8f/tRHNiG5bn8VtZq7mTrl57AIVTeTsK3+fsFI/YfukpCnp6VI+0c7huxZMvlp3C3VVHojo3v5m2cQWXXZH9f6XL3ItZyyV1xOqAr8tnvzBVt3F6VNrax7s2cefdm9Yuv2BZ353Y/p6/EXbT7Dgh3OJqVJuUeud65Fbbt97NK+w+PYrxUeKssfZdhy8v+qy/8r3X353YMKl9vwBnGmqH+mn9lw69EJXaFCs9kJMUmJ6uz/Uuv2n6XHWPNMvP1nX/HXqpRNixR+lCZ93Lp8+f+t7tgmO4GvLNqaNpsCcorNna+tGjVizK2bfmkF5bwQLHhYE5w2kST+FplWDbgS96Em1GZEMEzDzJpMKRYHFmGUVQRIUxMoSxakIIlWkOahClkOqBFlRNWHE0bIkcphRTAgyEJpUnmSXDmI5YMwgs2xcAMwqZqAiqbQiUozAUzJNiywvqYwiqJIsQImiGJrjTJJEyRLmaJosDBpySKIpjkArNAHMBEy/HUAPXALZGVh9nAnH/4caoZNo0idJoseZ73L7ACGb7sXIrmgeL6lDr0JZZKfRJCxNVpYxxa16gBDaTBkejwbo0HdIU5JmShLINZskiqV4kZZFXhBoFkPMyQrDmziRURGW+fj/9yCxkt2KtyCPhAjFeNIL/gpFDhs82RKxImJyxNozoFxX0nCipCz4I9cljNK1jNm8tXXmqs7BujDfjSE39QO6wKdBr+b3YpXUj2H0BkPyXIv+X733mecRBgAA',
  'aes128.pdf': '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',
  'aes256.pdf': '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',
  'aes256r5.pdf': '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',
  'userpw.pdf': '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',
  'aesperm.pdf': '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',
  'filters.pdf': 'H4sIAAAAAAACE1MNcHHTNdQz4TJUMFDIT8risrFR0A+pLEhV0HdOLEnMyU9X0A9ITE8tVjACKghSsLPjSs1LASk0wtAAUafvnZlSrBAdCzQgvzSvBKgKoccYSY9bZk5JapGCvk9UuEtqcn4K0ACf1Lz0kgwFU3NzkJ7ikqLUxFyuBtkedUXGA4cqzaTPqDkyfHFQUpjQkeKkKdHn0XHk0caKM0G6Ep3uiydJ3Gkyle87mWrUqbLJX3n6ySXBmiHbEo2nnn22WfLMpViL2f7Lg3/eZap0nHcpU2SXrVmv/6IrGVOtZMNaw5cGrwrNOuu0MmJZ+OppUnebtsavu5lr1q266Xzy9ptrwrVDtz0s3nr33Xbps5fuVuyOXx/++x7Tz8Z9jwol9tiZ8/YfelIw00YunHX60eRNkTnnnDVnHEvfPEvmXrPp/HMvS6161Tb7L77+cku0btj2xM1X337bLXvucuyO2/nbo//eZ648eO9Tpcw+e/PezYJ8R9iEGw/EJJpJ+rk7OnTcqLLu9msLnnkhKrdx1m8nRX8PBkZGhgMNAQYyApysTAcbLhTYKHA0OczQ4Go6sMOAp9nhhgVf84EfDgItjhIeQi0HLQJEWh0jIsRaD1YkSLQ5zsiQaju4o0Cm3fFGhVz7wR8N8zqVAqapcS4qmKfBpTRhmRbXog3rdLiVLmzT4170YZ8Bj7LAMSOexQbnTHiVA66Z8S4uuGfBpzz5lFXf4R0fbPqdb/yw6z/8k8Fhgoskh9OEI5YCLhNdIiXcJh6pVPCY5DJTw2vSkZ0GPpNdblr4TT7y0yFgiqukR9CUo5YBIVNdIyPCph6tTIiY5jozI2ra0Z0FMdNdb1bETT/6syFhhptkR9KMY5YTUma6Rc5Im3msckHGLLeZK7JmHdu5IWe2280debOP/TxQMMdd8kTRnOOWF0rmukfeKJt7vPJBxTz3mS+q5h3f+aFmvvvNH3Xzj/9iAiU+aFqCJkMTLMkwqDQPkvzQEqOJmQVSYkwuKs3TzQHL6JakFpfo5iYWZQO1U1U4mZaGw4STaWk4TDiZDqFVYk2JKeejGjDThylm+ojWdwx29vS0MIUlD7ecxJJUCCcWkViQCy6bOvfEQpcIK5tCjSyDGLU8BwtfRY8EK8VA66Ck9Ih0I32n0Dg7xfDoKA8VdZ06O0xnmGFJpkjWKuhD6IDEotxiBZCigKLUlMzkkvwiYGENLH1z8ouKFYzBrNLcvGIFE6Dj4E41RE7WFXMeC01MbmFWS2OTYGBgc2TwwXRNRVFqGpeBgjmXARwomJmaGpsqpCkgxCwVIDJ5CDFTCwwxQ0MDDDFzU3N0MUNjA0MMMRNjM4RYSVFiZk5qETiIgjOrUhXMgTk5P79EwRBWWxWXJBaVgN1uaGpuwaWq6urvxgUA+Bsb4vYGAAA=',
  'evil.lnk': 'H4sIAAAAAAACE+1VTWgTURD+0v+ih8YWjaI0VKIHyXbTVLBFwfyYttg0KbE2hBVMk43dNmlCkjbtxUtvnkQ99CLUHhQUBBHpoSKK4EGsiCcRD9WL4EXUq6Dfe5tGag+2FEHUGebvzbx5s7PzeP0ALC1VEPBQcgS+0bRLNfOkZ9drC57WV/UKeWXhmJQrdQjQWy+Cza0STlpa0BpeCb2wf+g2mhZeNeCQql7djXZft4b1cBouKWu7rkftGDYmktlSAcfRiBp8fDBra4vO2vZHFUZ0qSgf9zMMw8AEksiihALtnYityRqZKRT1jLsD8G4qbwQzzFeEjgzc4HbYkJayUm/fgD80fJ6HndpCxWEpdeR54ihlmijOAsZIe8XPKcv28n6D1EyqJi3f6tzRRBmKgC0ud1Bb/ebVhXC2pOcjo3o6rU25FFXLCbsgbEWf1gEr+ljRFCsxkGANdgQRZ0UJVqQgx1pTOEpNgVbma79BW9ctbQNfqfFEF7Op1HIVf6HiVyinSXVwsMMnWFOY2htW92+hk33MskNCK5GPsrNJos51sSZkgloEg5zxADykc+R9JA93eti7TvKY9Lup+dhzD3taom1Q65FRpn+MWi81c78XIekfIk/KfJMyf6ISb8j8QfIRGZ+rxI+wCq88yYdx8lbK7g3Nzo8ZELbCWKG3VMu7MO8ocaqNvGPTY/4XgYO9M7to8M44fvMN/A9/Kpw134H5aNlO6oXxYjbn1KeMtMqX6eXja3et1jbvrNvvHxpKpey2tzc+f/lkvdTZgIM3l579yi/enW3MXxp4tOd91ZmBRb9y5/bg3GKM6+LdqRX3kVLYk6RG2uJ9ckXCkXcXooH7/Ud8S1+bLx+YyzwPcr1GFNlK2iefWCfHz4nDpA6pucoobBOdHGYThVclutY0YLuZdP6exbSDsYvIxWfS2XjSGU8V9bwzPTG+xcXvMiVttSIJAAA=',
  'real.lnk': 'H4sIAAAAAAACE/NhYGBgFGFiAIEDYJLBbTYDB4MCkHHh5btPoqInGdFpBiiAM6BgL4MIg3zAA/8LCq+sMgUW3eBg0DYwmCvJoO9sFcOACdwYDMG0jmXmYgGGktTiEgYGIwZ2BhaG9/t0LFMXg8TVgPLMciBVX+UQOksYUhmKgSQD0EIPoB6YKQoMiXolFSUMJnBTMuGm6OaBVE1DcnMigx7QjAqoOQwMNkAsA/UWiNaFqrMGYkGQO4C4savKQAAkCPQSyMUxEAuB9ukxxCCZyM7gzGAFFIG5NAGif0EE1MzkjKLMYt2KgmIo36Hi+BT3X8fdNofF6B7bdlH0jdvZaqX6u4JTZjIIF4m1exGSB5kBAN0+6GjLAQAA',
  'phish.eml': 'H4sIAAAAAAACE81WbVPbOBD+npn8B01mmLbXOrGdBJIQJ8h5KXCFIyTQhs5NR7EVW40tG0vOC7/+Vg4lUEiHFj6cGECWVrvPvu85dSibU7eBpkkUonBZnDNHsrBIlySMA4rePj76auhF9VP99x2arPI5xPgkSrn7M92CSR/1hiejsyFiLsJ2xzDLaBolqOnQ6OAhdWsfjVL6AbjpddSlDjJ1cxcZekPXG2Udvddh5XPnP8ElLCjGZBUTo+jA99uUz3i04OirqZcBoWGUi/UM5WPNQNLbs0jIKVu+uwdVIa30dX0N5wkwevUHGJxKn3LJHCJZxLVzKtJAisZjUftIxFNLRFM5BcAgWIQyLirwSgtro8A+cmcstHjE4Y0bksSx1AvkU+LSpLihDhS1ModME66dEek3UFM5waEHG3atfK4PTxog8YyszkiArHYqp1qtfd0eWp2yhSszmvhUfhM0AcjUquhr9pbZg/dtCzVvbw42YltKbhystFHUAGRBfCCokyZUU3uXitnGworisavzuWE6+U4d2bjDM2l/Dg/785N/bpbjTz1/ZfPlMe+H5k3PH9rXY+fz7nI88D4N7WRiVvXJyt4dfz4WE1PO2xZot2Hjmv30athd8OpwqK5OqBDEo9pRFwxEJs5D65wcnfS0S5oI8F8DGUVwaifiEpyqjVYxBVeCR1lMElkK2ZK6+ygLdJKsrIL1cOlV06xUy7pZN02jVq6Vdd2yCvlcPqdpzyHdLpkEkiYcYmxO90HXrQhq5m5lt1ovVw1gb+qGWd/bhuBJ0p8RSLqUpTggjO8jxyeJoNIqMBFptVq1rpmFe/QJ4WJKE63Hnchl3Gug6zSS1NXihHFJJsrn+dyZ4oWUTg00Z4JJ5EsZi0aptHFKKYg8xtvMtcpdA0EuF1+ogC/D4B7+LE5+F/oTYZLPNRXnFiSdu2o141aXkgSlkC0fIM6Qn9ApaFBQCoJ+96pRSUhKgkLrh+qLxQIqGGD/kV4lwTzOeLNEWs1SDEHadNkcCbkKqOLoMgE+WTVUjSi0gDRKKIoTOmdRKqASC5mkjqpHAk0oh/vMDM0SMFG8REz4htkUrKAJdkMberwETMx1KUc3NImQumqWFLl6xkIPCahGtyop4DIhzl2ql2JIj6DosWk7BSLI+QLUVFf66oVRgDLBPF+uPxQ/aAIhIhnO+zydKAigLmy4Qn0utJqMx6lEnIQKdAxmUc/h39r2YLvMy63nR4qm/XlikjgObkt+KXanvwylCRF0t7Ih6YLzIgj8LI6IlMTxQzhXaT1lAVUa/mVlIfrmTZ/MoLiTbzud6o7d2emUd+yy2tdMSYogGIy0LTRHl9cD3Ovbg4uX/+Zzr8Hl/8DtdVweCk1y+jpuv3O6VVgwng0zLpGFLV6lx7X3R98HQzwggw7GPbxedrYd0IHt4SN1UMWD26tuBHc9D+67Hnz2gnQSXq6ODk+NfG4MCTYuD3AXX3RwjD9iXMFblw/yBvhUbS9ml4ORcXwx/d5Lzy/9Pj4WXRiFvPfY9uyVohhdRvglC7i90nI/VmHaumL2YvwlgGmhP/viXXTsK9B2bb2O+nO4wIeni+wgA+54doAPMZ4sQJ/DgTLqCsyETzyshr5OBTvYnuGPY/wpo/TwVWbwE2yPHFvtjrFjvaDzr0eWUjJ1aqb5y0CrTZj85RSzJfIUuGwyhIbBaXJwW2+LUeKth7blw6O7ea0fJQuSuNRdP3zVCapS26vXK3t79Uq9vLdrGPW6sW1+eZL0WfPLM/r/XmbUfC7TEKkeg27beHayaU4wdf85uvs1JXIkhT4sE0rC1y4sScqLk+1F5erzaQTjdEQG+t/PV+Z3+qei/Q9i6NM/Zg4AAA==',
  'winmail.dat': 'H4sIAAAAAAACE6uYb6dkIsTINoGDgYUBBBhBkH0CGwMHkPMEIsbwgoGRpYGRgQ/I9MzLSy1SKC5NykpNLmHgYWViAqrlY8AETAJAHbxARpBrgH9QSJ2hnmuEK8NsZib+BjaGIqC4bxQDHUBJXmqaQkFiZU5+YkocKxMr0LUOINcBsTwDuzkjkNYA4iKGVIYChnwgXcKgwGDEYADEJgx6QLEUhjQgncpQAcQMDMwMrGA9KuwA+P2rCjoBAAA=',
  'real.msg': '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',
};

// ---------------------------------------------------------------------------
import { gunzipSync } from 'zlib';
import { createHash } from 'crypto';
const P = await import('../src/lib/docs/pdf.js');
const PC = await import('../src/lib/docs/pdfCore.js');
const K = await import('../src/lib/docs/lnk.js');
const E = await import('../src/lib/docs/eml.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); } else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) { ok(name, got === want, got === want ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(String(got)).slice(0, 300)}`); }
const bytes = (k) => new Uint8Array(gunzipSync(Buffer.from(FIX[k], 'base64')));
const dataUrl = (k) => 'data:application/octet-stream;base64,' + Buffer.from(bytes(k)).toString('base64');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const EMBEDDED_SHA = 'deb30c7b5e8898f9fcb7893499459a98eb32e1c548c3413c0afa1ebac76dda63';
const JS_TEXT = "var x = unescape('%u4141'); app.alert('hi'); this.exportDataObject({cName:'invoice.pdf.exe', nLaunch:2});";

// ===========================================================================
// PDF keyword triage (expected values from the reference PDF keyword scanner)
// ===========================================================================
{
  const k = P.pdfKeywordCounts(bytes('evil.pdf'));
  eq('pdf triage header', k.header, '%PDF-1.7');
  const want = { obj: 10, endobj: 10, stream: 2, endstream: 2, xref: 1, trailer: 1, startxref: 1, '/Page': 1, '/JS': 1, '/JavaScript': 2, '/AA': 1, '/OpenAction': 1, '/AcroForm': 1, '/Launch': 1, '/EmbeddedFile': 1, '/XFA': 0, '/Encrypt': 0 };
  for (const [n, c] of Object.entries(want)) eq('pdf triage count ' + n, k.counts[n].count, c);
  eq('pdf triage obfuscated /JavaScript', k.counts['/JavaScript'].obfuscated, 1);
  eq('pdf triage %%EOF count', k.eofCount, 1);
  eq('pdf triage bytes after last EOF', k.bytesAfterLastEof, 27);
  const rep = P.pdfTriage(dataUrl('evil.pdf'));
  ok('pdf_triage report', rep.startsWith('PDF Keyword Triage') && /\/JavaScript\s+2\(1\)/.test(rep), rep.slice(0, 200));
  ok('pdf_triage rejects non-PDF', P.pdfTriage('68656c6c6f20776f726c64').startsWith('Error:'));
}

// ===========================================================================
// PDF structure: JS + OpenAction + Launch + embedded file (plain and object streams)
// ===========================================================================
for (const f of ['evil.pdf', 'objstm.pdf']) {
  const a = P.analyzePdf(bytes(f));
  eq(f + ' JS count', a.javascript.length, 1);
  eq(f + ' JS text', a.javascript[0] && a.javascript[0].code, JS_TEXT);
  ok(f + ' JS triggered by OpenAction', a.javascript[0] && /OpenAction/.test(a.javascript[0].trigger));
  eq(f + ' embedded files', a.embeddedFiles.length, 1);
  eq(f + ' embedded name', a.embeddedFiles[0].name, 'invoice.pdf.exe');
  eq(f + ' embedded sha256', a.embeddedFiles[0].sha256, EMBEDDED_SHA);
  eq(f + ' embedded magic', a.embeddedFiles[0].magic.label, 'PE executable (MZ)');
  eq(f + ' launch command', a.launches[0] && a.launches[0].file + ' ' + a.launches[0].params, 'cmd.exe /c calc.exe');
  eq(f + ' URI', a.uris[0] && a.uris[0].uri, 'http://evil.example/x?a=1');
  eq(f + ' page count', a.pageCount, 1);
  eq(f + ' info Author', a.info.Author, 'Mallory');
  eq(f + ' info Title (UTF-16BE)', a.info.Title, 'Test');
  ok(f + ' finding: auto JavaScript', a.findings.some((x) => x.severity === 'high' && /runs automatically/.test(x.message)));
  ok(f + ' finding: embedded executable', a.findings.some((x) => x.severity === 'critical' && /embedded executable/.test(x.message)));
  ok(f + ' finding: launch', a.findings.some((x) => /Launch action/.test(x.message)));
}
{
  const a = P.analyzePdf(bytes('evil.pdf'));
  ok('evil.pdf finding: obfuscated names', a.findings.some((x) => /obfuscated/.test(x.message)));
  ok('evil.pdf finding: data after EOF', a.findings.some((x) => /after the last %%EOF/.test(x.message)));
  ok('evil.pdf GoToR action found', a.actions.some((x) => x.type === 'GoToR' && x.target === '\\\\attacker\\share\\doc.pdf'));
  const o = P.analyzePdf(bytes('objstm.pdf'));
  ok('objstm.pdf has an object stream with 7 objects', o.objStms.length === 1 && o.objStms[0].objects.length === 7);
  ok('objstm.pdf xref stream decoded (PNG predictor)', o.xrefStreams.length === 1 && o.xrefStreams[0].compressed === 7, JSON.stringify(o.xrefStreams.map((x) => ({ ...x, W: 0 }))));
  const url = P.pdfEmbeddedFiles(dataUrl('objstm.pdf'), '0');
  ok('pdf_embedded_files returns a data URL', url.startsWith('data:application/x-msdownload;base64,'));
  eq('pdf_embedded_files payload hash', sha(Buffer.from(url.split(',')[1], 'base64')), EMBEDDED_SHA);
  ok('pdf_embedded_files by name', P.pdfEmbeddedFiles(dataUrl('objstm.pdf'), 'invoice.pdf.exe').startsWith('data:'));
  ok('pdf_embedded_files missing entry', P.pdfEmbeddedFiles(dataUrl('objstm.pdf'), '9').startsWith('Error:'));
  const js = P.pdfJavascript(dataUrl('objstm.pdf'));
  ok('pdf_javascript report contains full code', js.includes(JS_TEXT));
  const objs = P.pdfObjects(dataUrl('objstm.pdf'));
  ok('pdf_objects lists ObjStm members', objs.includes('in ObjStm') && objs.includes('xref stream'));
  const one = P.pdfObjects(dataUrl('evil.pdf'), '9');
  ok('pdf_objects single object decodes filter chain', one.includes(JS_TEXT) && one.includes('ASCIIHexDecode > FlateDecode'));
  const full = P.pdfAnalyze(dataUrl('evil.pdf'));
  ok('pdf_analyze report', full.startsWith('PDF Analysis') && full.includes('[CRITICAL]') && full.includes(JS_TEXT));
}

// ===========================================================================
// PDF encryption (fixtures encrypted by a reference PDF tool with an empty user password)
// ===========================================================================
for (const [f, algo] of [['rc40.pdf', 'RC4-40'], ['rc128.pdf', 'RC4-128'], ['aes128.pdf', 'AES-128-CBC'], ['aes256.pdf', 'AES-256-CBC'], ['aes256r5.pdf', 'AES-256-CBC'], ['aesperm.pdf', 'AES-128-CBC']]) {
  const a = P.analyzePdf(bytes(f));
  ok(f + ' decrypted', a.encryption && a.encryption.decrypted, JSON.stringify(a.encryption));
  ok(f + ' algorithm ' + algo, a.encryption && a.encryption.algorithm.includes(algo), a.encryption && a.encryption.algorithm);
  eq(f + ' JS after decryption', a.javascript[0] && a.javascript[0].code, JS_TEXT);
  eq(f + ' embedded sha256 after decryption', a.embeddedFiles[0] && a.embeddedFiles[0].sha256, EMBEDDED_SHA);
  eq(f + ' Author after decryption', a.info.Author, 'Mallory');
}
{
  const a = P.analyzePdf(bytes('aesperm.pdf'));
  eq('aesperm.pdf P', a.encryption.P, -3376);
  eq('aesperm.pdf allowed', a.encryption.permissions.join('|'), 'copy / extract text and graphics|extract for accessibility');
  const u = P.analyzePdf(bytes('userpw.pdf'));
  ok('userpw.pdf reported as needing a password', u.encryption && !u.encryption.decrypted && /user password/.test(u.encryption.reason));
}

// ===========================================================================
// PDF filters (expected hashes from an independent PDF library)
// ===========================================================================
{
  const m = PC.parsePdf(bytes('filters.pdf'));
  const want = { 3: '8a59b0590563bbc2efa30c1f34c442ac4de1c978e4b9a201ed6ca1fdb0312569', 4: '46b291848c9ad5ff7fc0471bad7d499f1f27c17f1139be428aefabb7797df962', 5: '9154b0c93f31df775b1e4e746a63cf3648a622e4cdfcdf08a4926220db0d2032', 6: 'd88f8011f1be43c3c9b1321368080fe8f2f535704eb3dfcc734629c195b91e67' };
  const names = { 3: 'LZWDecode', 4: 'RunLengthDecode', 5: 'ASCII85Decode > FlateDecode', 6: 'FlateDecode + TIFF predictor 2' };
  for (const n of [3, 4, 5, 6]) eq('filter ' + names[n], sha(m.getStream(m.objects.get(n + ' 0')).data), want[n]);
  // malformed input never throws
  const broken = bytes('evil.pdf').slice(0, 700);
  ok('truncated PDF yields a report', P.pdfAnalyze('data:;base64,' + Buffer.from(broken).toString('base64')).startsWith('PDF Analysis'));
  ok('garbage PDF-ish input yields a report', typeof P.pdfAnalyze(Buffer.from('%PDF-1.4\n1 0 obj << /A [1 2 << /B (unterminated').toString('hex')) === 'string');
}

// ===========================================================================
// LNK (expected values from a reference LNK parser)
// ===========================================================================
{
  const r = K.parseLnk(bytes('evil.lnk'));
  eq('lnk target', r.target, 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  eq('lnk flags', r.header.flags, 767);
  eq('lnk created', r.header.created, '2023-11-14T22:13:20.000Z');
  eq('lnk file size', r.header.fileSize, 450560);
  eq('lnk icon index', r.header.iconIndex, 70);
  eq('lnk show command', r.header.showCommandName, 'SW_SHOWMINNOACTIVE');
  eq('lnk hot key', r.header.hotKey, 'CTRL+F');
  eq('lnk arguments', r.strings.arguments, ' '.repeat(120) + '-nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA');
  eq('lnk working dir', r.strings.workingDir, '%TEMP%');
  eq('lnk icon location', r.strings.iconLocation, 'C:\\Windows\\System32\\shell32.dll');
  eq('lnk volume serial', r.linkInfo.volume.serial, '1234-ABCD');
  eq('lnk volume label', r.linkInfo.volume.label, 'OS');
  const env = r.extraBlocks.find((b) => b.signature === '0xA0000001');
  eq('lnk environment block', env && env.fields.unicode, '%windir%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
  const tr = r.extraBlocks.find((b) => b.signature === '0xA0000003');
  eq('lnk tracker machine id', tr && tr.fields.machineId, 'desktop-evil01');
  eq('lnk tracker MAC', tr && tr.fields.droidFile.mac, '08:00:27:aa:bb:cc');
  eq('lnk tracker UUID time', tr && tr.fields.droidFile.timestamp, '2026-12-09T17:04:54.937Z');
  const ps = r.extraBlocks.find((b) => b.signature === '0xA0000009');
  eq('lnk property store SID', ps && ps.fields.properties[0].value, 'S-1-5-21-1111-2222-3333-1001');
  eq('lnk appended size', r.appended && r.appended.size, 84);
  eq('lnk appended sha256', r.appended && r.appended.sha256, '22ea6f14cf036a2a530982d9a622edebb33285c333c2794e4a32ce9f71b9b800');
  for (const re of [/LOLBin: powershell\.exe/, /whitespace characters/, /PowerShell download/, /icon location disguises/, /appended after/]) ok('lnk finding ' + re.source, r.findings.some((f) => re.test(f.message)));
  const rep = K.lnkParse(dataUrl('evil.lnk'));
  ok('lnk_parse report', rep.startsWith('Windows Shortcut (LNK)') && rep.includes('TrackerDataBlock'));
  const url = K.lnkParse(dataUrl('evil.lnk'), true);
  ok('lnk_parse extract appended', url.startsWith('data:application/x-msdownload;base64,'));
  const real = K.parseLnk(bytes('real.lnk'));
  eq('real lnk ID list path', real.idList.path, 'C:\\test\\a.txt');
  eq('real lnk machine', real.extraBlocks[0].fields.machineId, 'chris-xps');
  eq('real lnk droid time', real.extraBlocks[0].fields.droidFile.timestamp, '2008-09-10T10:23:17.364Z');
  ok('lnk rejects non-LNK', K.lnkParse('00112233').startsWith('Error:'));
  ok('truncated lnk gives partial report', K.lnkParse('data:;base64,' + Buffer.from(bytes('evil.lnk').slice(0, 400)).toString('base64')).includes('Parser warnings'));
}

// ===========================================================================
// EML (expected values from a reference MIME library)
// ===========================================================================
{
  const e = E.parseEml(bytes('phish.eml'));
  const h = (n) => e.headers.find((x) => x.name === n).decoded;
  eq('eml subject (encoded words)', h('Subject'), 'Zażółć gęślą jaźń - konto zablokowane 🔒');
  eq('eml from display name', e.addresses.From[0].name, 'PayPal Säkerhet service@paypal.com');
  eq('eml parts', e.parts.map((p) => p.contentType).join(','), 'multipart/mixed,multipart/alternative,text/plain,text/html,application/pdf,application/ms-tnef,message/rfc822,multipart/mixed,text/plain,application/octet-stream');
  eq('eml attachment 0 name (RFC 2231)', e.attachments[0].name, 'Faktura_żółta.pdf.exe');
  eq('eml attachment 0 sha256', e.attachments[0].sha256, '6a00b83e4e42cfbad131f17140f5cb9bd013e7eb6857d3429c941d4a39397a05');
  eq('eml winmail.dat sha256', e.attachments[1].sha256, '0ed43144568026eab8abf77d30a1aebd9ef3683072b9a6d2d0c031b3266a0ba5');
  eq('eml TNEF entry name', e.attachments[1].tnef.attachments[0].name, 'report 2024.pdf.exe');
  eq('eml TNEF entry sha256', e.attachments[1].tnef.attachments[0].sha256, 'f3ce82685c8d344cb6fbbd379ff3cb1593cefd2e7ac233887ddb7570849fa1fd');
  const nested = e.attachments.find((a) => a.name === 'run.bat');
  ok('eml nested attachment found inside attached message', nested && /attached message/.test(nested.nested));
  eq('eml nested attachment sha256', nested && nested.sha256, '6504e18f0b2cd1971d67ed1ee34c3cf1d1feda4a211cfe8ad8e6dbca94dcd014');
  eq('eml plain body (QP, iso-8859-2)', e.texts[0].text, 'Plain part: visit https://paypa1.com/login?id=1 now.\r\n');
  eq('eml received hops', e.hops.length, 2);
  eq('eml hop delay', e.hops[1].delay, 25);
  eq('eml first hop ip', e.hops[0].ip, '203.0.113.9');
  eq('eml dmarc', e.auth.verdicts.dmarc, 'fail');
  ok('eml link mismatch', e.html[0].analysis.mismatches.length === 1 && e.html[0].analysis.mismatches[0].hrefHost === '203.0.113.9');
  eq('eml hidden blocks', e.html[0].analysis.hidden.length, 2);
  eq('eml tracking pixel', e.html[0].analysis.trackingPixels[0], 'https://track.example/pixel.gif?u=ceo');
  for (const re of [/executable attachment/, /Reply-To/, /lookalike domains: paypal\.com vs paypa1\.com/, /double extension/, /link text shows/, /HTML form/, /Return-Path/]) ok('eml finding ' + re.source, e.findings.some((f) => re.test(f.message)));
  const rep = E.emlParse(dataUrl('phish.eml'));
  ok('eml_parse report', rep.startsWith('Email Message') && rep.includes('Received chain (2 hops'));
  const list = E.emlAttachments(dataUrl('phish.eml'));
  ok('eml_attachments list', list.includes('[3] run.bat') && list.includes('TNEF entry'));
  const u0 = E.emlAttachments(dataUrl('phish.eml'), '0');
  eq('eml_attachments extract by index', sha(Buffer.from(u0.split(',')[1], 'base64')), '6a00b83e4e42cfbad131f17140f5cb9bd013e7eb6857d3429c941d4a39397a05');
  const ut = E.emlAttachments(dataUrl('phish.eml'), '1/0');
  eq('eml_attachments extract TNEF entry', sha(Buffer.from(ut.split(',')[1], 'base64')), 'f3ce82685c8d344cb6fbbd379ff3cb1593cefd2e7ac233887ddb7570849fa1fd');
  const ub = E.emlAttachments(dataUrl('phish.eml'), 'run.bat');
  eq('eml_attachments extract nested by name', Buffer.from(ub.split(',')[1], 'base64').toString(), 'echo hi\r\n');
  const tl = E.emlAttachments(dataUrl('winmail.dat'));
  ok('eml_attachments on raw TNEF', tl.includes('report 2024.pdf.exe'));
  eq('punycode decode', E.punyDecodeDomain('xn--pypal-4ve.com'), 'pаypal.com');
  eq('confusable skeleton', E.domainSkeleton('xn--pypal-4ve.com'), E.domainSkeleton('paypal.com'));
  ok('eml rejects binary', E.emlParse('00010203').startsWith('Error:'));
}

// ===========================================================================
// MSG (expected values from a reference Outlook message parser)
// ===========================================================================
{
  const m = E.parseMsg(bytes('real.msg'));
  eq('msg subject', m.subject, 'asd');
  eq('msg sender name', m.props[0x0c1a], 'Florian Kinder');
  eq('msg recipients', m.recipients.map((r) => r.type + ' ' + r.name + ' <' + r.address + '>').join('; '), 'To Florian Kinder <Florian.Kinder@mcl.de>');
  eq('msg submit time', m.fixed[0x0039], '2020-07-16T14:24:30.000Z');
  eq('msg plain body length', m.body.length, 13);
  eq('msg decompressed RTF length', m.rtf.length, 2593);
  ok('msg HTML recovered from RTF', m.rtfHtml && m.rtfHtml.includes('asdadadad') && m.rtfHtml.startsWith('<html'));
  ok('msg transport headers parsed', m.headers.some((x) => x.name === 'Subject' && x.decoded === 'asd'));
  const rep = E.msgParse(dataUrl('real.msg'));
  ok('msg_parse report', rep.startsWith('Outlook Message (.msg)') && rep.includes('Florian.Kinder@mcl.de'));
  ok('eml_parse delegates compound files to msg', E.emlParse(dataUrl('real.msg')).startsWith('Outlook Message'));
  ok('msg_parse rejects non-CFB', E.msgParse('00112233').startsWith('Error:'));
}

// ===========================================================================
// OPS / PARAMS contract
// ===========================================================================
{
  const all = [...P.OPS, ...K.OPS, ...E.OPS];
  eq('OPS ids', all.map((o) => o.id).join(','), 'pdf_triage,pdf_objects,pdf_javascript,pdf_embedded_files,pdf_analyze,lnk_parse,eml_parse,eml_attachments,msg_parse');
  ok('OPS shape', all.every((o) => o.category === 'document_analysis' && typeof o.func === 'function' && Array.isArray(o.params)));
  const params = { ...P.PARAMS, ...K.PARAMS, ...E.PARAMS };
  ok('every op param defined', all.every((o) => o.params.every((p) => params[p])));
  ok('empty input returns Error', all.every((o) => String(o.func('')).startsWith('Error:')));
}

console.log(`\n${'='.repeat(60)}`);
console.log(`docsTriage.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
