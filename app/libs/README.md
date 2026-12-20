Поместите файл `libbox.aar` (собранный из `SagerNet/sing-box`) в эту папку (`app/libs/libbox.aar`).

Сборка из исходников `SagerNet/sing-box` (нужны Go и Android NDK):

```bash
go run ./cmd/internal/build_libbox -target android
```

После добавления файла `libbox.aar` Gradle подключит его автоматически через `fileTree(dir: 'libs', include: ['*.aar', '*.jar'])`.
