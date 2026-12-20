# Manual installation

Use this method if you do not want to use the installer. Download the ZIP file from the
[latest release](https://github.com/samhan-io/ReefCrypt/releases/latest). It is named like
`ReefCrypt-1.1.2-win32.zip`.

The ZIP contains the five DLLs, `fish_10.mrc`, `README.md`, `README.BLOWINI`,
`blow.ini-EXAMPLE` and `SECURITY.md`.

## Portable mIRC

1. Shut down mIRC.
2. Extract all `*.dll` files and `fish_10.mrc` to the folder that contains `mirc.exe`.
3. If you do not have a configuration file yet, extract `blow.ini-EXAMPLE` and rename it to
   `blow.ini`.
4. Start mIRC.
5. Load the script:

    ```text
    //load -rs $qt($nofile($mircexe) $+ fish_10.mrc)
    ```

6. Restart mIRC.

## mIRC that is not portable

1. Extract the `*.dll` files to your `Program Files\mIRC` folder.
2. Extract `fish_10.mrc` and `blow.ini` to `%appdata%\mIRC`.
3. Load the script:

    ```text
    //load -rs fish_10.mrc
    ```

4. Restart mIRC.

## After the first start

- If the status window says that ReefCrypt enabled OpenSSL loading in `mirc.ini`, restart
  mIRC. The script sets `load=1` under `[ssl]` when it is missing.
- Check the path that ReefCrypt uses for `blow.ini`:

    ```text
    //echo %blow_ini
    ```

- Run `/fishdebug` to check the installation. See [Diagnostics](../troubleshooting/diagnostics.md).

!!! warning "Load the script before you connect"
    `fish_10.mrc` must be loaded before any connection is made. If it is loaded while you are
    connected, the status window tells you so: reconnect to each server.
