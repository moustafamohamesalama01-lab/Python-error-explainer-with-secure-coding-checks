"""Esegue un programma con limiti di tempo, memoria e numero di processi.

ATTENZIONE: non è una sandbox. Il programma può ancora leggere e scrivere i tuoi
file e usare la rete. I limiti fermano cicli infiniti e consumo di memoria.
Per codice di cui non ti fidi serve una macchina virtuale.

Su Windows usa i Job Object (il limite vale anche per i processi figli).
Su Linux e Mac usa resource; i processi figli possono sopravvivere al tempo
scaduto, e su Mac il limite di memoria può non essere applicato.
"""

import os
import subprocess
import sys

SECONDI = 60
MEMORIA_MB = 256
PROCESSI = 10
NOMI_SEGRETI = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL")


class TempoScaduto(Exception):
    pass


def ambiente_pulito(ambiente=None):
    """Le variabili d'ambiente senza quelle che sembrano contenere segreti."""
    ambiente = os.environ if ambiente is None else ambiente
    return {
        nome: valore
        for nome, valore in ambiente.items()
        if not any(s in nome.upper() for s in NOMI_SEGRETI)
    }


def _job_windows(memoria, secondi, processi):
    import ctypes
    from ctypes import wintypes

    class Base(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class Estese(ctypes.Structure):
        _fields_ = [
            ("Base", Base),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateJobObjectW.restype = wintypes.HANDLE
    k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    job = k.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    info = Estese()
    # tempo CPU del job, processi attivi, memoria del job, chiudi tutto alla fine
    info.Base.LimitFlags = 0x4 | 0x8 | 0x200 | 0x2000
    info.Base.PerJobUserTimeLimit = secondi * 10_000_000
    info.Base.ActiveProcessLimit = processi
    info.JobMemoryLimit = memoria
    if not k.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
        errore = ctypes.WinError(ctypes.get_last_error())
        k.CloseHandle(job)
        raise errore
    return k, job


def _limiti_posix(memoria, secondi):
    def applica():
        import resource

        for nome, valore in (("RLIMIT_AS", memoria), ("RLIMIT_CPU", secondi)):
            try:
                tipo = getattr(resource, nome)
                _, massimo = resource.getrlimit(tipo)
                if massimo != resource.RLIM_INFINITY:
                    valore = min(valore, massimo)
                resource.setrlimit(tipo, (valore, valore))
            except (AttributeError, OSError, ValueError):
                # Su Mac il limite di memoria spesso non si può impostare (vedi sopra).
                # In ogni altro caso non si parte senza limiti.
                if not (sys.platform == "darwin" and nome == "RLIMIT_AS"):
                    raise

    return applica


def esegui_limitato(comando, secondi=SECONDI, memoria_mb=MEMORIA_MB, processi=PROCESSI, **opzioni):
    """Come subprocess.run, con i limiti. Lancia TempoScaduto se supera il tempo.

    Se non riesce ad applicare i limiti lancia OSError: non esegue senza limiti.
    """
    memoria = memoria_mb * 1024 * 1024
    opzioni.setdefault("env", ambiente_pulito())
    k = job = None
    if os.name == "nt":
        k, job = _job_windows(memoria, secondi, processi)
        opzioni["creationflags"] = 0x4  # parte in pausa, così non sfugge al job
    else:
        opzioni["preexec_fn"] = _limiti_posix(memoria, secondi)
    processo = None
    try:
        try:
            processo = subprocess.Popen(comando, **opzioni)
        except subprocess.SubprocessError as errore:  # preexec_fn fallita
            raise OSError("impossibile applicare i limiti") from errore
        if job is not None:
            import ctypes
            from ctypes import wintypes

            maniglia = wintypes.HANDLE(int(processo._handle))
            if not k.AssignProcessToJobObject(job, maniglia):
                raise ctypes.WinError(ctypes.get_last_error())
            ripresa = ctypes.WinDLL("ntdll").NtResumeProcess
            ripresa.argtypes = [wintypes.HANDLE]
            if ripresa(maniglia) != 0:
                raise OSError("impossibile avviare il programma con i limiti")
        try:
            uscita, errori = processo.communicate(timeout=secondi)
        except subprocess.TimeoutExpired:
            raise TempoScaduto(secondi)
        return subprocess.CompletedProcess(comando, processo.returncode, uscita, errori)
    finally:
        if job is not None:
            k.CloseHandle(job)  # KILL_ON_JOB_CLOSE: ferma anche i processi figli
        if processo is not None and processo.poll() is None:
            processo.kill()
            processo.communicate()


if __name__ == "__main__":
    sys.exit("Usa: python spiega_errore.py --limiti nome_file.py")
