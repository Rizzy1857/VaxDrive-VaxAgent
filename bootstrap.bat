@echo off
pushd "%~dp0"
echo Bootstrapping VaxDrive Solution...

if not exist VaxDrive.slnx dotnet new sln -n VaxDrive --format slnx
dotnet sln VaxDrive.slnx add VaxAgent\VaxAgent.csproj
dotnet sln VaxDrive.slnx add VaxDock\VaxDock.csproj
dotnet sln VaxDrive.slnx add Tests\VaxAgent.Tests\VaxAgent.Tests.csproj
dotnet sln VaxDrive.slnx add Tests\VaxDock.Tests\VaxDock.Tests.csproj

echo Done! Open VaxDrive.slnx in Visual Studio or Rider.
pause
